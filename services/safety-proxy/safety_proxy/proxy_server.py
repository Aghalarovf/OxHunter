"""Async HTTP & HTTPS (CONNECT) Forward Proxy Server (port 8888).

Supports:
- Standard HTTP proxy requests (full L7 scope, body-size, Identity Firewall, rate limit, circuit breaker)
- HTTPS CONNECT tunneling (scope, internal/metadata IP + DNS check, kill-switch severance, rate limit, circuit breaker)
- Local Live Burp Mode (forwards allowed traffic upstream to configurable BURP_UPSTREAM_URL)
- Headless SaaS Mode (forwards allowed traffic directly to authorized target)
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from http import HTTPStatus
from urllib.parse import urlparse

import aiohttp

from .engine import EngagementRuntime, SafetyGatewayEngine
from .models import GuardrailDecision

logger = logging.getLogger("oxhunter.safety_proxy")

HOP_BY_HOP_REQUEST_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "x-oxhunter-engagement",
    }
)

HOP_BY_HOP_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)

MAX_HEADER_BYTES = 64 * 1024


def _status_phrase(code: int) -> str:
    try:
        return HTTPStatus(code).phrase
    except ValueError:
        return "Unknown"


def _parse_host_port(authority: str, default_port: int = 443) -> tuple[str, int]:
    text = (authority or "").strip()
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            host = text[1:end]
            rest = text[end + 1 :]
            if rest.startswith(":"):
                try:
                    return host, int(rest[1:])
                except ValueError:
                    return host, default_port
            return host, default_port
    if ":" in text:
        host, port_str = text.rsplit(":", 1)
        try:
            return host, int(port_str)
        except ValueError:
            return host, default_port
    return text, default_port


class AsyncSafetyProxyServer:
    """Hardened asyncio HTTP/HTTPS forward proxy enforcing SafetyGatewayEngine policies."""

    def __init__(self, engine: SafetyGatewayEngine) -> None:
        self.engine = engine
        self._server: asyncio.AbstractServer | None = None
        self._session: aiohttp.ClientSession | None = None
        self._bound_port: int = engine.config.proxy_port

    @property
    def port(self) -> int:
        return self._bound_port

    async def start(
        self, host: str | None = None, port: int | None = None
    ) -> tuple[str, int]:
        bind_host = host if host is not None else self.engine.config.proxy_host
        bind_port = port if port is not None else self.engine.config.proxy_port

        timeout = aiohttp.ClientTimeout(total=self.engine.config.upstream_timeout_seconds)
        connector = aiohttp.TCPConnector(ssl=False, limit=0)
        self._session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            auto_decompress=False,
            cookie_jar=aiohttp.DummyCookieJar(),
        )
        self._server = await asyncio.start_server(
            self._handle_client, bind_host, bind_port
        )
        sock = self._server.sockets[0]
        actual_host, actual_port = sock.getsockname()[:2]
        self._bound_port = actual_port
        logger.info("Safety Proxy listening on %s:%s", actual_host, actual_port)
        return str(actual_host), int(actual_port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await self._read_header_block(reader)
            if not raw_head:
                return

            request_line, headers = self._parse_headers(raw_head)
            if not request_line:
                await self._send_simple_error(writer, 400, "malformed-request", "Malformed HTTP request line.")
                return

            parts = request_line.split(" ", 2)
            if len(parts) < 2:
                await self._send_simple_error(writer, 400, "malformed-request", "Invalid HTTP request line.")
                return

            method = parts[0].upper()
            target = parts[1].strip()

            if method == "CONNECT":
                await self._handle_connect(reader, writer, target, headers)
            else:
                await self._handle_http(reader, writer, method, target, headers)
        except asyncio.IncompleteReadError:
            pass
        except ConnectionResetError:
            pass
        except Exception as exc:
            logger.debug("Proxy client handler error: %s", exc)
            try:
                await self._send_simple_error(
                    writer, 502, "proxy-error", f"Proxy handling error: {exc}"
                )
            except Exception:
                pass
        finally:
            try:
                if not writer.is_closing():
                    writer.close()
                    await writer.wait_closed()
            except Exception:
                pass

    async def _read_header_block(self, reader: asyncio.StreamReader) -> bytes:
        try:
            data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            if len(data) > MAX_HEADER_BYTES:
                return b""
            return data
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            return b""

    @staticmethod
    def _parse_headers(raw_head: bytes) -> tuple[str, dict[str, str]]:
        text = raw_head.decode("iso-8859-1", errors="replace")
        lines = text.split("\r\n")
        if not lines:
            return "", {}
        request_line = lines[0].strip()
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                break
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        return request_line, headers

    async def _read_request_body(
        self,
        reader: asyncio.StreamReader,
        headers: dict[str, str],
        max_bytes: int,
    ) -> tuple[bytes, bool, int]:
        """Read HTTP body while enforcing max_bytes. Returns (body, exceeded, total_bytes)."""
        lower = {k.lower(): v for k, v in headers.items()}
        te = lower.get("transfer-encoding", "").lower()

        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            while True:
                size_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
                if not size_line:
                    break
                size_str = size_line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_str, 16)
                except ValueError:
                    break
                if chunk_size == 0:
                    # Consume trailing CRLF / trailer headers
                    while True:
                        trailer = await asyncio.wait_for(reader.readline(), timeout=5.0)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                total += chunk_size
                if total > max_bytes:
                    return b"", True, total
                chunk_data = await asyncio.wait_for(
                    reader.readexactly(chunk_size), timeout=15.0
                )
                await asyncio.wait_for(reader.readexactly(2), timeout=5.0)  # CRLF
                chunks.append(chunk_data)
            return b"".join(chunks), False, total

        cl_raw = lower.get("content-length")
        if not cl_raw:
            return b"", False, 0

        try:
            content_length = int(cl_raw)
        except ValueError:
            return b"", False, 0

        if content_length <= 0:
            return b"", False, 0
        if content_length > max_bytes:
            return b"", True, content_length

        body = await asyncio.wait_for(
            reader.readexactly(content_length), timeout=15.0
        )
        return body, False, len(body)

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        headers: dict[str, str],
    ) -> None:
        lower = {k.lower(): v for k, v in headers.items()}

        # Reconstruct full URL if origin-form path was sent with Host header
        if target.startswith(("http://", "https://")):
            full_url = target
        else:
            host_hdr = lower.get("host", "").strip()
            path_part = target if target.startswith("/") else f"/{target}"
            full_url = f"http://{host_hdr}{path_part}" if host_hdr else target

        parsed = urlparse(full_url if "://" in full_url else f"http://{full_url}")
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"

        engagement_id, supplied_token = self.engine.extract_engagement_from_headers(headers)
        max_body = self.engine.get_max_body_bytes(engagement_id)
        body, body_exceeded, actual_body_size = await self._read_request_body(
            reader, headers, max_body
        )

        decision, rt, concurrency_acquired = await self.engine.evaluate_http_request(
            engagement_id=engagement_id,
            method=method,
            url=full_url,
            headers=headers,
            body=body,
            supplied_token=supplied_token,
            body_exceeded=body_exceeded,
            actual_body_size=actual_body_size,
        )

        upstream_mode, burp_url = self.engine.resolve_upstream(rt.policy if rt else None)
        eff_eid = rt.engagement_id if rt else (engagement_id or "unassigned")

        if not decision.allowed:
            self.engine.log_traffic(
                rt,
                engagement_id=eff_eid,
                method=method,
                url=full_url,
                host=host,
                path=path,
                status_code=decision.status_code,
                allowed=False,
                block_reason=decision.reason,
                detail=decision.detail,
                upstream_mode=upstream_mode,
                request_bytes=actual_body_size,
                detected_identities=decision.detected_identities,
            )
            await self._send_blocked_response(writer, decision)
            return

        assert rt is not None
        start_t = time.monotonic()
        try:
            forward_headers = {
                k: v
                for k, v in headers.items()
                if k.lower() not in HOP_BY_HOP_REQUEST_HEADERS
            }
            assert self._session is not None
            async with self._session.request(
                method=method,
                url=full_url,
                headers=forward_headers,
                data=body if body else None,
                proxy=burp_url if upstream_mode == "burp" else None,
                allow_redirects=False,
            ) as resp:
                resp_body = await resp.read()
                latency_ms = (time.monotonic() - start_t) * 1000.0
                self.engine.record_upstream_response(rt, host, resp.status, latency_ms)

                self.engine.log_traffic(
                    rt,
                    engagement_id=eff_eid,
                    method=method,
                    url=full_url,
                    host=host,
                    path=path,
                    status_code=resp.status,
                    allowed=True,
                    latency_ms=latency_ms,
                    upstream_mode=upstream_mode,
                    request_bytes=actual_body_size,
                    response_bytes=len(resp_body),
                    detected_identities=decision.detected_identities,
                )

                await self._write_upstream_response(
                    writer, resp.status, resp.reason or _status_phrase(resp.status), resp.raw_headers, resp_body
                )
        except Exception as exc:
            latency_ms = (time.monotonic() - start_t) * 1000.0
            self.engine.record_upstream_error(rt, host)
            self.engine.log_traffic(
                rt,
                engagement_id=eff_eid,
                method=method,
                url=full_url,
                host=host,
                path=path,
                status_code=502,
                allowed=True,
                detail=f"Upstream error: {exc}",
                latency_ms=latency_ms,
                upstream_mode=upstream_mode,
                request_bytes=actual_body_size,
                detected_identities=decision.detected_identities,
            )
            await self._send_simple_error(
                writer, 502, "upstream-error", f"Upstream request failed: {exc}"
            )
        finally:
            if concurrency_acquired:
                self.engine.release_concurrency(rt.engagement_id)

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        headers: dict[str, str],
    ) -> None:
        target_host, target_port = _parse_host_port(target, default_port=443)
        engagement_id, supplied_token = self.engine.extract_engagement_from_headers(headers)

        decision, rt, concurrency_acquired = await self.engine.evaluate_connect_request(
            engagement_id=engagement_id,
            target_host=target_host,
            target_port=target_port,
            supplied_token=supplied_token,
        )

        upstream_mode, burp_url = self.engine.resolve_upstream(rt.policy if rt else None)
        eff_eid = rt.engagement_id if rt else (engagement_id or "unassigned")
        connect_url = f"https://{target_host}:{target_port}/"

        if not decision.allowed:
            self.engine.log_traffic(
                rt,
                engagement_id=eff_eid,
                method="CONNECT",
                url=connect_url,
                host=target_host.lower(),
                path="/",
                status_code=decision.status_code,
                allowed=False,
                block_reason=decision.reason,
                detail=decision.detail,
                upstream_mode=upstream_mode,
            )
            await self._send_blocked_response(writer, decision)
            return

        assert rt is not None
        upstream_writer: asyncio.StreamWriter | None = None
        start_t = time.monotonic()
        try:
            if upstream_mode == "burp" and burp_url:
                parsed_burp = urlparse(burp_url)
                b_host = parsed_burp.hostname or "127.0.0.1"
                b_port = parsed_burp.port or 8080
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(b_host, b_port),
                    timeout=self.engine.config.connect_timeout_seconds,
                )
                connect_req = (
                    f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                    f"Host: {target_host}:{target_port}\r\n"
                    f"Proxy-Connection: Keep-Alive\r\n\r\n"
                ).encode("iso-8859-1")
                upstream_writer.write(connect_req)
                await upstream_writer.drain()
                burp_head = await asyncio.wait_for(
                    upstream_reader.readuntil(b"\r\n\r\n"),
                    timeout=self.engine.config.connect_timeout_seconds,
                )
                status_line = burp_head.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
                if " 200" not in status_line:
                    raise RuntimeError(f"Burp upstream rejected CONNECT: {status_line}")
            else:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(target_host, target_port),
                    timeout=self.engine.config.connect_timeout_seconds,
                )

            latency_ms = (time.monotonic() - start_t) * 1000.0
            self.engine.record_upstream_response(rt, target_host.lower(), 200, latency_ms)
            self.engine.log_traffic(
                rt,
                engagement_id=eff_eid,
                method="CONNECT",
                url=connect_url,
                host=target_host.lower(),
                path="/",
                status_code=200,
                allowed=True,
                latency_ms=latency_ms,
                upstream_mode=upstream_mode,
            )

            writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: OxHunter-Safety-Proxy\r\n\r\n")
            await writer.drain()

            self.engine.register_writer(rt.engagement_id, writer)
            self.engine.register_writer(rt.engagement_id, upstream_writer)

            await self._pipe_bidirectional(reader, writer, upstream_reader, upstream_writer, rt)
        except Exception as exc:
            latency_ms = (time.monotonic() - start_t) * 1000.0
            self.engine.record_upstream_error(rt, target_host.lower())
            self.engine.log_traffic(
                rt,
                engagement_id=eff_eid,
                method="CONNECT",
                url=connect_url,
                host=target_host.lower(),
                path="/",
                status_code=502,
                allowed=True,
                detail=f"CONNECT upstream error: {exc}",
                latency_ms=latency_ms,
                upstream_mode=upstream_mode,
            )
            await self._send_simple_error(
                writer, 502, "connect-failed", f"CONNECT tunnel failed: {exc}"
            )
        finally:
            self.engine.unregister_writer(rt.engagement_id, writer)
            if upstream_writer is not None:
                self.engine.unregister_writer(rt.engagement_id, upstream_writer)
                try:
                    if not upstream_writer.is_closing():
                        upstream_writer.close()
                        await upstream_writer.wait_closed()
                except Exception:
                    pass
            if concurrency_acquired:
                self.engine.release_concurrency(rt.engagement_id)

    async def _pipe_bidirectional(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        rt: EngagementRuntime,
    ) -> None:
        async def _relay(
            src: asyncio.StreamReader, dst: asyncio.StreamWriter
        ) -> None:
            try:
                while not rt.killed:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    if rt.killed:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    if dst.can_write_eof() and not dst.is_closing():
                        dst.write_eof()
                except Exception:
                    pass

        t1 = asyncio.create_task(_relay(client_reader, upstream_writer))
        t2 = asyncio.create_task(_relay(upstream_reader, client_writer))
        done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    @staticmethod
    async def _write_upstream_response(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        raw_headers: tuple[tuple[bytes, bytes], ...],
        body: bytes,
    ) -> None:
        lines = [f"HTTP/1.1 {status} {reason}".encode("iso-8859-1")]
        for raw_k, raw_v in raw_headers:
            k_lower = raw_k.decode("iso-8859-1", errors="ignore").lower()
            if k_lower in HOP_BY_HOP_RESPONSE_HEADERS:
                continue
            lines.append(raw_k + b": " + raw_v)
        lines.append(f"Content-Length: {len(body)}".encode("iso-8859-1"))
        lines.append(b"Connection: close")
        header_blob = b"\r\n".join(lines) + b"\r\n\r\n"
        writer.write(header_blob + body)
        await writer.drain()

    @staticmethod
    async def _send_blocked_response(
        writer: asyncio.StreamWriter, decision: GuardrailDecision
    ) -> None:
        payload = json.dumps(
            {
                "blocked": True,
                "reason": decision.reason,
                "detail": decision.detail,
                "signal": decision.signal,
                "retry_after": decision.retry_after,
            }
        ).encode("utf-8")
        phrase = _status_phrase(decision.status_code)
        hdrs = [
            f"HTTP/1.1 {decision.status_code} {phrase}",
            "Content-Type: application/json",
            f"Content-Length: {len(payload)}",
            "X-OxHunter-Blocked: true",
            f"X-OxHunter-Block-Reason: {decision.reason}",
            "Connection: close",
        ]
        if decision.signal:
            hdrs.append(f"X-OxHunter-Signal: {decision.signal}")
        if decision.retry_after is not None:
            hdrs.append(f"Retry-After: {int(max(1, round(decision.retry_after)))}")
        raw = ("\r\n".join(hdrs) + "\r\n\r\n").encode("iso-8859-1") + payload
        writer.write(raw)
        await writer.drain()

    @staticmethod
    async def _send_simple_error(
        writer: asyncio.StreamWriter, status_code: int, reason: str, detail: str
    ) -> None:
        payload = json.dumps(
            {"blocked": False, "error": reason, "detail": detail}
        ).encode("utf-8")
        phrase = _status_phrase(status_code)
        raw = (
            f"HTTP/1.1 {status_code} {phrase}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"X-OxHunter-Block-Reason: {reason}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("iso-8859-1") + payload
        writer.write(raw)
        await writer.drain()
