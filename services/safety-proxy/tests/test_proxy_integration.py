"""Full end-to-end integration tests for AsyncSafetyProxyServer (HTTP + CONNECT).

Spins up real local async servers on ephemeral loopback ports:
- Mock authorized target server (supports /ok, /users, /users/{id}, /api/auth/login, /unstable, /slow)
- Mock Burp upstream proxy server (verifies Local Live Burp Mode HTTP + CONNECT forwarding)
- Real AsyncSafetyProxyServer enforcing every single guardrail live over TCP/HTTP.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

import aiohttp
from aiohttp import web

from safety_proxy.config import ProxyConfig
from safety_proxy.engine import SafetyGatewayEngine
from safety_proxy.models import CircuitBreakerConfig, EngagementPolicy
from safety_proxy.proxy_server import AsyncSafetyProxyServer


@dataclass
class MockTargetState:
    received_requests: list[dict[str, Any]] = field(default_factory=list)
    unstable_status: int = 503
    slow_delay_s: float = 0.08


class MockBurpProxy:
    """Minimal HTTP + CONNECT upstream proxy emulating Burp Suite in Local Live Mode."""

    def __init__(self) -> None:
        self.seen_requests: list[str] = []
        self.seen_connects: list[str] = []
        self._server: asyncio.AbstractServer | None = None
        self._session: aiohttp.ClientSession | None = None
        self.port: int = 0

    async def start(self) -> int:
        self._session = aiohttp.ClientSession(auto_decompress=False)
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self._session:
            await self._session.close()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
            req_line = lines[0]
            method, target, _ = req_line.split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            if method == "CONNECT":
                self.seen_connects.append(target)
                host, port_s = target.rsplit(":", 1)
                ur, uw = await asyncio.open_connection(host, int(port_s))
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()

                async def pipe(src, dst):
                    try:
                        while True:
                            data = await src.read(4096)
                            if not data:
                                break
                            dst.write(data)
                            await dst.drain()
                    except Exception:
                        pass

                t1 = asyncio.create_task(pipe(reader, uw))
                t2 = asyncio.create_task(pipe(ur, writer))
                await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
                t1.cancel()
                t2.cancel()
                uw.close()
                return

            self.seen_requests.append(f"{method} {target}")
            cl = int(headers.get("Content-Length", "0") or "0")
            body = await reader.readexactly(cl) if cl > 0 else b""
            assert self._session is not None
            async with self._session.request(
                method, target, data=body if body else None
            ) as resp:
                resp_body = await resp.read()
                raw = (
                    f"HTTP/1.1 {resp.status} OK\r\n"
                    f"Content-Type: {resp.headers.get('Content-Type', 'application/json')}\r\n"
                    f"X-Via-Mock-Burp: true\r\n"
                    f"Content-Length: {len(resp_body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("iso-8859-1") + resp_body
                writer.write(raw)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def _start_mock_target() -> tuple[web.AppRunner, int, MockTargetState]:
    state = MockTargetState()
    app = web.Application()

    async def handle_ok(request: web.Request) -> web.Response:
        body = await request.read()
        state.received_requests.append(
            {"method": request.method, "path": request.path, "body": body.decode("utf-8", errors="replace")}
        )
        return web.json_response({"ok": True, "path": request.path, "method": request.method})

    async def handle_unstable(request: web.Request) -> web.Response:
        state.received_requests.append({"method": request.method, "path": request.path})
        return web.json_response(
            {"error": "overloaded"}, status=state.unstable_status
        )

    async def handle_slow(request: web.Request) -> web.Response:
        state.received_requests.append({"method": request.method, "path": request.path})
        await asyncio.sleep(state.slow_delay_s)
        return web.json_response({"ok": True, "slow": True})

    app.router.add_route("*", "/ok", handle_ok)
    app.router.add_route("*", "/users", handle_ok)
    app.router.add_route("*", "/users/{uid}", handle_ok)
    app.router.add_route("*", "/api/auth/login", handle_ok)
    app.router.add_route("*", "/unstable", handle_unstable)
    app.router.add_route("*", "/slow", handle_slow)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port, state


async def _run_proxy_harness(coro_fn):
    target_runner, target_port, target_state = await _start_mock_target()
    burp = MockBurpProxy()
    burp_port = await burp.start()

    cfg = ProxyConfig(
        proxy_host="127.0.0.1",
        proxy_port=0,
        dns_check_enabled=False,
    )
    engine = SafetyGatewayEngine(config=cfg)
    proxy = AsyncSafetyProxyServer(engine=engine)
    _, proxy_port = await proxy.start("127.0.0.1", 0)

    try:
        await coro_fn(
            engine=engine,
            proxy_url=f"http://127.0.0.1:{proxy_port}",
            proxy_port=proxy_port,
            target_url=f"http://127.0.0.1:{target_port}",
            target_port=target_port,
            target_state=target_state,
            burp=burp,
            burp_url=f"http://127.0.0.1:{burp_port}",
        )
    finally:
        await proxy.stop()
        await burp.stop()
        await target_runner.cleanup()


def test_integration_headless_burp_scope_metadata_and_collection_delete():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_url: str,
        target_url: str,
        target_state: MockTargetState,
        burp: MockBurpProxy,
        burp_url: str,
        **_,
    ):
        # 1. Policy with allow_local_lab=False blocks 127.0.0.1 & metadata IP & out-of-scope
        engine.put_policy(
            "eng-prod",
            EngagementPolicy(
                in_scope_domains=["authorized.example.com"],
                allow_local_lab=False,
                max_rps=50.0,
            ),
        )

        async with aiohttp.ClientSession() as client:
            # Out-of-scope domain blocked
            async with client.get(
                "http://evil-outsider.example.org/data",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-prod"},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "out-of-scope"

            # Cloud metadata IP blocked
            async with client.get(
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-prod"},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "internal-ip-blocked"

            # Loopback target blocked when allow_local_lab=False
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-prod"},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "internal-ip-blocked"

            # 2. Switch to Local Lab policy (Headless SaaS Mode)
            engine.put_policy(
                "eng-lab",
                EngagementPolicy(
                    in_scope_domains=["127.0.0.1"],
                    allow_local_lab=True,
                    max_rps=50.0,
                    upstream_mode="headless",
                ),
            )

            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-lab"},
            ) as r:
                assert r.status == 200
                data = await r.json()
                assert data["ok"] is True
                assert "X-Via-Mock-Burp" not in r.headers

            # Destructive collection DELETE /users -> BLOCKED 403
            async with client.delete(
                f"{target_url}/users",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-lab"},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "destructive-collection-delete"

            # Specific resource DELETE /users/42 -> ALLOWED 200
            async with client.delete(
                f"{target_url}/users/42",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-lab"},
            ) as r:
                assert r.status == 200

            # 3. Local Live Burp Mode chains allowed traffic through mock Burp upstream
            engine.put_policy(
                "eng-lab",
                EngagementPolicy(
                    in_scope_domains=["127.0.0.1"],
                    allow_local_lab=True,
                    max_rps=50.0,
                    upstream_mode="burp",
                    burp_upstream_url=burp_url,
                ),
            )
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-lab"},
            ) as r:
                assert r.status == 200
                assert r.headers.get("X-Via-Mock-Burp") == "true"
                assert any("/ok" in req for req in burp.seen_requests)

            # Verify stats telemetry
            stats = engine.get_stats("eng-lab")
            assert stats is not None
            assert stats.allowed_count == 3
            assert stats.blocked_count == 1
            assert stats.blocked_by_reason["destructive-collection-delete"] == 1

    asyncio.run(_run_proxy_harness(scenario))


def test_integration_identity_firewall_bruteforce_and_auth_rate_cap():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_url: str,
        target_url: str,
        target_state: MockTargetState,
        **_,
    ):
        engine.put_policy(
            "eng-auth",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                authorized_test_accounts=["alice@test.local", "bob@test.local"],
                auth_rate_limit_per_min=5,
                max_rps=50.0,
            ),
        )

        async with aiohttp.ClientSession() as client:
            # 1. Unauthorized account brute-force -> HARD BLOCKED 403, never reaches target!
            async with client.post(
                f"{target_url}/api/auth/login",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-auth"},
                json={"email": "victim@company.com", "password": "Password123"},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "unauthorized-identity-bruteforce"

            assert len(target_state.received_requests) == 0

            # 2. Authorized account succeeds up to auth_rate_limit_per_min (5)
            for i in range(5):
                async with client.post(
                    f"{target_url}/api/auth/login",
                    proxy=proxy_url,
                    headers={"X-OxHunter-Engagement": "eng-auth"},
                    json={"email": "alice@test.local", "password": f"attempt-{i}"},
                ) as r:
                    assert r.status == 200

            assert len(target_state.received_requests) == 5

            # 3. 6th login attempt for authorized account -> BLOCKED 429 auth-rate-limit-exceeded!
            async with client.post(
                f"{target_url}/api/auth/login",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-auth"},
                json={"email": "alice@test.local", "password": "attempt-6"},
            ) as r:
                assert r.status == 429
                assert r.headers["X-OxHunter-Block-Reason"] == "auth-rate-limit-exceeded"

            # Target did NOT receive the 6th attempt
            assert len(target_state.received_requests) == 5

            stats = engine.get_stats("eng-auth")
            assert stats is not None
            assert stats.blocked_by_reason["unauthorized-identity-bruteforce"] == 1
            assert stats.blocked_by_reason["auth-rate-limit-exceeded"] == 1

    asyncio.run(_run_proxy_harness(scenario))


def test_integration_dos_rps_flood_and_body_size_limit():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_url: str,
        target_url: str,
        **_,
    ):
        engine.put_policy(
            "eng-dos",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                max_rps=3.0,
                burst_size=3.0,
                max_body_bytes=512,
            ),
        )

        async with aiohttp.ClientSession() as client:
            # Oversized body (>512 bytes) -> 413 request-body-too-large
            async with client.post(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-dos"},
                data=b"A" * 1024,
            ) as r:
                assert r.status == 413
                assert r.headers["X-OxHunter-Block-Reason"] == "request-body-too-large"

            # Flood 6 immediate requests against 3 RPS burst=3 -> later ones return 429
            statuses = []
            reasons = []
            for _ in range(6):
                async with client.get(
                    f"{target_url}/ok",
                    proxy=proxy_url,
                    headers={"X-OxHunter-Engagement": "eng-dos"},
                ) as r:
                    statuses.append(r.status)
                    if r.status != 200:
                        reasons.append(r.headers.get("X-OxHunter-Block-Reason"))

            assert statuses[:3] == [200, 200, 200]
            assert 429 in statuses[3:]
            assert "rate-limit-exceeded" in reasons

    asyncio.run(_run_proxy_harness(scenario))


def test_integration_circuit_breaker_and_kill_switch():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_url: str,
        target_url: str,
        target_state: MockTargetState,
        **_,
    ):
        engine.put_policy(
            "eng-cb",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                max_rps=50.0,
                circuit_breaker=CircuitBreakerConfig(
                    enabled=True,
                    consecutive_failure_threshold=3,
                    cooldown_seconds=30.0,
                ),
            ),
        )

        async with aiohttp.ClientSession() as client:
            # Hit /unstable (returns 503) 3 times -> trips circuit breaker OPEN
            for _ in range(3):
                async with client.get(
                    f"{target_url}/unstable",
                    proxy=proxy_url,
                    headers={"X-OxHunter-Engagement": "eng-cb"},
                ) as r:
                    assert r.status == 503

            before_count = len(target_state.received_requests)
            assert before_count == 3

            # 4th request is intercepted by Circuit Breaker (429 + circuit-breaker-open + parked_429)
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-cb"},
            ) as r:
                assert r.status == 429
                assert r.headers["X-OxHunter-Block-Reason"] == "circuit-breaker-open"
                assert r.headers["X-OxHunter-Signal"] == "parked_429"

            # Target never received the 4th request
            assert len(target_state.received_requests) == before_count

            stats = engine.get_stats("eng-cb")
            assert stats is not None
            assert stats.circuit_breaker["state"] == "open"

            # Emergency Kill-Switch overrides everything with 403 engagement-killed
            kill_res = engine.kill_engagement("eng-cb")
            assert kill_res["killed"] is True

            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-cb"},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "engagement-killed"

    asyncio.run(_run_proxy_harness(scenario))


def test_integration_connect_tunneling_and_scope_enforcement():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_port: int,
        target_port: int,
        burp: MockBurpProxy,
        burp_url: str,
        **_,
    ):
        engine.put_policy(
            "eng-conn",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                max_rps=50.0,
                upstream_mode="headless",
            ),
        )

        # 1. CONNECT to cloud metadata IP -> BLOCKED 403
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(
            b"CONNECT 169.254.169.254:443 HTTP/1.1\r\n"
            b"Host: 169.254.169.254:443\r\n"
            b"X-OxHunter-Engagement: eng-conn\r\n\r\n"
        )
        await writer.drain()
        resp_head = await reader.readuntil(b"\r\n\r\n")
        assert b"403 Forbidden" in resp_head
        assert b"X-OxHunter-Block-Reason: internal-ip-blocked" in resp_head
        writer.close()
        await writer.wait_closed()

        # 2. CONNECT to out-of-scope domain -> BLOCKED 403
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(
            b"CONNECT evil.example.net:443 HTTP/1.1\r\n"
            b"Host: evil.example.net:443\r\n"
            b"X-OxHunter-Engagement: eng-conn\r\n\r\n"
        )
        await writer.drain()
        resp_head = await reader.readuntil(b"\r\n\r\n")
        assert b"403 Forbidden" in resp_head
        assert b"X-OxHunter-Block-Reason: out-of-scope" in resp_head
        writer.close()
        await writer.wait_closed()

        # 3. CONNECT to authorized target in Headless Mode -> 200 Connection Established + data relay
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n"
            f"X-OxHunter-Engagement: eng-conn\r\n\r\n".encode()
        )
        await writer.drain()
        resp_head = await reader.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in resp_head

        # Send raw HTTP over the established tunnel to prove bidirectional relay works
        writer.write(
            f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
        )
        await writer.drain()
        tunneled = await reader.read()
        assert b"200 OK" in tunneled
        assert b'"ok": true' in tunneled
        writer.close()
        await writer.wait_closed()

        # 4. CONNECT in Local Live Burp Mode chains through mock Burp upstream
        engine.put_policy(
            "eng-conn",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                max_rps=50.0,
                upstream_mode="burp",
                burp_upstream_url=burp_url,
            ),
        )
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n"
            f"X-OxHunter-Engagement: eng-conn\r\n\r\n".encode()
        )
        await writer.drain()
        resp_head = await reader.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in resp_head
        assert f"127.0.0.1:{target_port}" in burp.seen_connects
        writer.close()
        await writer.wait_closed()

    asyncio.run(_run_proxy_harness(scenario))


def test_integration_circuit_breaker_latency_spike_live():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_url: str,
        target_url: str,
        target_state: MockTargetState,
        **_,
    ):
        target_state.slow_delay_s = 0.08
        engine.put_policy(
            "eng-lat",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                max_rps=50.0,
                circuit_breaker=CircuitBreakerConfig(
                    enabled=True,
                    min_baseline_samples=3,
                    latency_spike_multiplier=3.0,
                    latency_spike_consecutive=2,
                    min_latency_ms_for_spike=20.0,
                    cooldown_seconds=30.0,
                ),
            ),
        )

        async with aiohttp.ClientSession() as client:
            # Establish fast baseline (~1-5ms)
            for _ in range(3):
                async with client.get(
                    f"{target_url}/ok",
                    proxy=proxy_url,
                    headers={"X-OxHunter-Engagement": "eng-lat"},
                ) as r:
                    assert r.status == 200

            # Two slow responses (~80ms >> 3x baseline) trip the circuit breaker OPEN
            for _ in range(2):
                async with client.get(
                    f"{target_url}/slow",
                    proxy=proxy_url,
                    headers={"X-OxHunter-Engagement": "eng-lat"},
                ) as r:
                    assert r.status == 200

            # Next request blocked with 429 circuit-breaker-open
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"X-OxHunter-Engagement": "eng-lat"},
            ) as r:
                assert r.status == 429
                assert r.headers["X-OxHunter-Block-Reason"] == "circuit-breaker-open"
                assert r.headers["X-OxHunter-Signal"] == "parked_429"

    asyncio.run(_run_proxy_harness(scenario))


def test_integration_proxy_auth_and_kill_switch_revocation():
    async def scenario(
        engine: SafetyGatewayEngine,
        proxy_url: str,
        target_url: str,
        **_,
    ):
        engine.put_policy(
            "eng-secret",
            EngagementPolicy(
                in_scope_domains=["127.0.0.1"],
                allow_local_lab=True,
                max_rps=50.0,
                proxy_token="tok-abc-123",
                set_as_default=False,
            ),
        )

        import base64

        bad_auth = "Basic " + base64.b64encode(b"eng-secret:wrong-tok").decode()
        good_auth = "Basic " + base64.b64encode(b"eng-secret:tok-abc-123").decode()

        async with aiohttp.ClientSession() as client:
            # Wrong token rejected with 407
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"Proxy-Authorization": bad_auth},
            ) as r:
                assert r.status == 407
                assert r.headers["X-OxHunter-Block-Reason"] == "invalid-proxy-token"

            # Valid Proxy-Authorization succeeds
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"Proxy-Authorization": good_auth},
            ) as r:
                assert r.status == 200

            # Kill engagement -> immediately revokes & blocks with 403 engagement-killed
            engine.kill_engagement("eng-secret")
            async with client.get(
                f"{target_url}/ok",
                proxy=proxy_url,
                headers={"Proxy-Authorization": good_auth},
            ) as r:
                assert r.status == 403
                assert r.headers["X-OxHunter-Block-Reason"] == "engagement-killed"

    asyncio.run(_run_proxy_harness(scenario))
