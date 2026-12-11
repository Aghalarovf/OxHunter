#!/usr/bin/env python3
"""VerumX8 Session Watchdog & Auto-Refresh Daemon.
Maintains persistent dual-role (Actor A & Actor B) authentication state,
listens for browser extension sync events, and runs keepalive heartbeats to eliminate session drift.
Authorized testing only.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_PORT = 8998
DEFAULT_STORAGE = "sessions.json"


class SessionStore:
    def __init__(self, filepath: str = DEFAULT_STORAGE) -> None:
        self.filepath = filepath
        self.lock = threading.Lock()
        self.data: dict[str, Any] = {
            "actor_a": {
                "token": "",
                "cookie": "",
                "headers": {},
                "csrf": "",
                "domain": "",
                "last_sync": "",
                "source": "initial",
            },
            "actor_b": {
                "token": "",
                "cookie": "",
                "headers": {},
                "csrf": "",
                "domain": "",
                "last_sync": "",
                "source": "initial",
            },
            "metadata": {
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "last_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
        }
        self.load()

    def load(self) -> None:
        with self.lock:
            if os.path.isfile(self.filepath):
                try:
                    with open(self.filepath, "r", encoding="utf-8") as f:
                        saved = json.load(f)
                        if "actor_a" in saved:
                            self.data["actor_a"].update(saved["actor_a"])
                        if "actor_b" in saved:
                            self.data["actor_b"].update(saved["actor_b"])
                except Exception as e:
                    sys.stderr.write(f"[!] Warning: Could not read {self.filepath}: {e}\n")

    def save(self) -> None:
        with self.lock:
            self.data["metadata"]["last_updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            try:
                os.makedirs(os.path.dirname(os.path.abspath(self.filepath)), exist_ok=True)
            except Exception:
                pass
            with open(self.filepath, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)

    def update_actor(
        self,
        actor: str,
        token: str | None = None,
        cookie: str | None = None,
        headers: dict[str, str] | None = None,
        csrf: str | None = None,
        domain: str | None = None,
        source: str = "manual",
    ) -> None:
        key = f"actor_{actor.lower().strip()}"
        if key not in {"actor_a", "actor_b"}:
            key = "actor_a" if "a" in key else "actor_b"

        with self.lock:
            target = self.data[key]
            if token:
                target["token"] = token
            if cookie:
                if isinstance(cookie, list):
                    cookie_parts = []
                    for c in cookie:
                        if isinstance(c, dict) and "name" in c and "value" in c:
                            cookie_parts.append(f"{c['name']}={c['value']}")
                        elif isinstance(c, str):
                            cookie_parts.append(c)
                    target["cookie"] = "; ".join(cookie_parts)
                else:
                    target["cookie"] = str(cookie)
            if headers:
                if isinstance(headers, dict):
                    target["headers"].update(headers)
                elif isinstance(headers, list):
                    for item in headers:
                        if isinstance(item, dict) and "name" in item and "value" in item:
                            target["headers"][item["name"]] = item["value"]
                        elif isinstance(item, str) and ":" in item:
                            hk, hv = item.split(":", 1)
                            target["headers"][hk.strip()] = hv.strip()
            if csrf is not None:
                target["csrf"] = csrf
            if domain:
                target["domain"] = domain
            target["last_sync"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            target["source"] = source

        self.save()

    def get_actor(self, actor: str) -> dict[str, Any]:
        key = f"actor_{actor.lower().strip()}"
        if key not in {"actor_a", "actor_b"}:
            key = "actor_a" if "a" in key else "actor_b"
        with self.lock:
            return dict(self.data[key])

    def get_all(self) -> dict[str, Any]:
        with self.lock:
            return json.loads(json.dumps(self.data))


def make_watchdog_handler(store: SessionStore, ping_config: dict[str, Any]):
    class WatchdogHTTPHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            # Clean quiet logs
            sys.stderr.write(f"[Watchdog] {self.command} {self.path} - {args[0] if args else ''}\n")

        def _send_cors(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Actor-Role")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._send_cors()
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            params = urllib.parse.parse_qs(parsed.query)

            if path == "/health":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self._send_cors()
                self.end_headers()
                all_data = store.get_all()
                res = {
                    "status": "ok",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "has_actor_a": bool(all_data["actor_a"]["token"] or all_data["actor_a"]["cookie"]),
                    "has_actor_b": bool(all_data["actor_b"]["token"] or all_data["actor_b"]["cookie"]),
                    "ping_url": ping_config.get("url"),
                }
                self.wfile.write(json.dumps(res, indent=2).encode())
                return

            if path == "/session":
                actor = params.get("actor", ["a"])[0]
                session_data = store.get_actor(actor)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self._send_cors()
                self.end_headers()
                self.wfile.write(json.dumps(session_data, indent=2).encode())
                return

            if path == "/sessions":
                all_data = store.get_all()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self._send_cors()
                self.end_headers()
                self.wfile.write(json.dumps(all_data, indent=2).encode())
                return

            if path == "/env":
                all_data = store.get_all()
                a = all_data["actor_a"]
                b = all_data["actor_b"]
                lines = [
                    f'export TOKEN_A="{a.get("token", "")}"',
                    f'export COOKIE_A="{a.get("cookie", "")}"',
                    f'export CSRF_A="{a.get("csrf", "")}"',
                    f'export TOKEN_B="{b.get("token", "")}"',
                    f'export COOKIE_B="{b.get("cookie", "")}"',
                    f'export CSRF_B="{b.get("csrf", "")}"',
                ]
                text = "\n".join(lines) + "\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self._send_cors()
                self.end_headers()
                self.wfile.write(text.encode())
                return

            self.send_response(404)
            self._send_cors()
            self.end_headers()
            self.wfile.write(b'{"error": "Not found"}')

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
            try:
                payload = json.loads(raw_body)
            except Exception:
                payload = {}

            if path == "/sync":
                actor = payload.get("actor") or "a"
                token = payload.get("bearer") or payload.get("token")
                cookies = payload.get("cookies") or payload.get("cookie")
                headers = payload.get("headers") or {}
                csrf = payload.get("csrf") or payload.get("csrf_token") or payload.get("xsrf_token")
                if not csrf:
                    norm_headers: dict[str, str] = {}
                    if isinstance(headers, dict):
                        norm_headers = headers
                    elif isinstance(headers, list):
                        for item in headers:
                            if isinstance(item, dict) and "name" in item and "value" in item:
                                norm_headers[item["name"]] = item["value"]
                            elif isinstance(item, str) and ":" in item:
                                hk, hv = item.split(":", 1)
                                norm_headers[hk.strip()] = hv.strip()
                    for hk, hv in norm_headers.items():
                        if hk.lower() in {"x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrf-header"}:
                            csrf = hv
                            break
                domain = payload.get("domain") or ""
                source = payload.get("source") or "extension_sync"

                store.update_actor(
                    actor=actor,
                    token=token,
                    cookie=cookies,
                    headers=headers,
                    csrf=csrf,
                    domain=domain,
                    source=source,
                )

                sys.stderr.write(
                    f"\033[92m[+] Watchdog: Synced Actor {actor.upper()} (Token: {bool(token)}, Cookies: {bool(cookies)}, CSRF: {bool(csrf)}, Domain: {domain})\033[0m\n"
                )

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self._send_cors()
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "actor": actor, "status": "updated"}).encode())
                return

            if path == "/heartbeat":
                url = payload.get("url")
                interval = payload.get("interval", 60)
                if url:
                    ping_config["url"] = url
                    ping_config["interval"] = float(interval)

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self._send_cors()
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "ping_config": ping_config}).encode())
                return

            self.send_response(404)
            self._send_cors()
            self.end_headers()
            self.wfile.write(b'{"error": "Not found"}')

    return WatchdogHTTPHandler


def heartbeat_worker(store: SessionStore, ping_config: dict[str, Any], stop_event: threading.Event) -> None:
    """Sends periodic light requests to target URL using saved credentials to prevent idle timeout."""
    sys.stderr.write("[*] Heartbeat keepalive worker initialized.\n")
    while not stop_event.is_set():
        url = ping_config.get("url")
        interval = float(ping_config.get("interval", 60))

        if url:
            all_data = store.get_all()
            for actor_name in ["actor_a", "actor_b"]:
                sec = all_data.get(actor_name, {})
                token = sec.get("token")
                cookie = sec.get("cookie")
                if not token and not cookie:
                    continue

                headers = {
                    "User-Agent": "verumx8-session-watchdog-heartbeat",
                    "Accept": "application/json, text/plain, */*",
                }
                if token:
                    headers["Authorization"] = f"Bearer {token}" if not token.startswith("Bearer ") else token
                if cookie:
                    headers["Cookie"] = cookie

                try:
                    req = urllib.request.Request(url, headers=headers, method="GET")
                    with urllib.request.urlopen(req, timeout=4.0) as resp:
                        pass
                except urllib.error.HTTPError as e:
                    if e.code in {401, 403}:
                        sys.stderr.write(f"\033[93m[!] Heartbeat: {actor_name.upper()} returned HTTP {e.code} on {url} (Session may have expired!)\033[0m\n")
                except Exception:
                    pass

        stop_event.wait(interval)


def run_daemon(port: int = DEFAULT_PORT, storage: str = DEFAULT_STORAGE, ping_url: str | None = None, interval: int = 60) -> int:
    store = SessionStore(filepath=storage)
    ping_config: dict[str, Any] = {"url": ping_url, "interval": interval}

    socketserver.TCPServer.allow_reuse_address = True
    server = socketserver.TCPServer(("127.0.0.1", port), make_watchdog_handler(store, ping_config))

    stop_event = threading.Event()
    worker = threading.Thread(target=heartbeat_worker, args=(store, ping_config, stop_event), daemon=True)
    worker.start()

    print(f"\033[92m[+] VerumX8 Auth Watchdog running on http://127.0.0.1:{port}\033[0m")
    print(f"[*] Session Storage File: {os.path.abspath(storage)}")
    if ping_url:
        print(f"[*] Periodic Keep-Alive Ping: {ping_url} (Every {interval}s)")
    print("[*] Ready to accept browser extension sync requests at /sync")
    print("[*] Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping Watchdog daemon...")
    finally:
        stop_event.set()
        server.shutdown()
        server.server_close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="VerumX8 Session Watchdog & Dual-Role Synchronization Daemon")
    subparsers = parser.add_subparsers(dest="command", help="Subcommand to execute")

    # Daemon command
    daemon_parser = subparsers.add_parser("daemon", help="Run background watchdog HTTP server")
    daemon_parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Server port (default: {DEFAULT_PORT})")
    daemon_parser.add_argument("--storage", default=DEFAULT_STORAGE, help=f"Path to sessions JSON file (default: {DEFAULT_STORAGE})")
    daemon_parser.add_argument("--ping-url", help="Target API URL for periodic keep-alive pings (e.g. https://target.com/api/me)")
    daemon_parser.add_argument("--interval", type=int, default=60, help="Heartbeat ping interval in seconds (default: 60)")

    # Get command
    get_parser = subparsers.add_parser("get", help="Get current session credentials for an actor")
    get_parser.add_argument("--actor", choices=["a", "b"], default="a", help="Actor role (a or b)")
    get_parser.add_argument("--storage", default=DEFAULT_STORAGE, help="Storage file path")

    # Set command
    set_parser = subparsers.add_parser("set", help="Manually set credentials for an actor")
    set_parser.add_argument("--actor", choices=["a", "b"], required=True, help="Actor role (a or b)")
    set_parser.add_argument("--token", help="Bearer token")
    set_parser.add_argument("--cookie", help="Cookie string")
    set_parser.add_argument("--csrf", help="Anti-CSRF token")
    set_parser.add_argument("--storage", default=DEFAULT_STORAGE, help="Storage file path")

    # Env command
    env_parser = subparsers.add_parser("env", help="Output export statements for bash environment")
    env_parser.add_argument("--storage", default=DEFAULT_STORAGE, help="Storage file path")

    # Status command
    status_parser = subparsers.add_parser("status", help="Display current session status and token health")
    status_parser.add_argument("--storage", default=DEFAULT_STORAGE, help="Storage file path")

    args = parser.parse_args()

    if not args.command or args.command == "daemon":
        port = getattr(args, "port", DEFAULT_PORT)
        storage = getattr(args, "storage", DEFAULT_STORAGE)
        ping_url = getattr(args, "ping_url", None)
        interval = getattr(args, "interval", 60)
        return run_daemon(port=port, storage=storage, ping_url=ping_url, interval=interval)

    store = SessionStore(filepath=args.storage)

    if args.command == "get":
        sec = store.get_actor(args.actor)
        print(json.dumps(sec, indent=2))
        return 0

    if args.command == "set":
        store.update_actor(actor=args.actor, token=args.token, cookie=args.cookie, csrf=args.csrf, source="cli_set")
        print(f"[+] Updated Actor {args.actor.upper()} credentials in {args.storage}")
        return 0

    if args.command == "env":
        all_data = store.get_all()
        a = all_data["actor_a"]
        b = all_data["actor_b"]
        print(f'export TOKEN_A="{a.get("token", "")}"')
        print(f'export COOKIE_A="{a.get("cookie", "")}"')
        print(f'export CSRF_A="{a.get("csrf", "")}"')
        print(f'export TOKEN_B="{b.get("token", "")}"')
        print(f'export COOKIE_B="{b.get("cookie", "")}"')
        print(f'export CSRF_B="{b.get("csrf", "")}"')
        return 0

    if args.command == "status":
        all_data = store.get_all()
        print("=" * 60)
        print("VERUMX8 SESSION WATCHDOG STATUS")
        print("=" * 60)
        for act in ["actor_a", "actor_b"]:
            d = all_data[act]
            tok = d.get("token") or ""
            tok_preview = (tok[:16] + "..." + tok[-8:]) if len(tok) > 24 else (tok or "<NONE>")
            ck = d.get("cookie") or ""
            ck_preview = (ck[:20] + "...") if len(ck) > 20 else (ck or "<NONE>")
            csrf = d.get("csrf") or ""
            csrf_preview = (csrf[:16] + "..." + csrf[-6:]) if len(csrf) > 22 else (csrf or "<NONE>")
            print(f"[{act.upper()}]:")
            print(f"  Bearer Token : {tok_preview}")
            print(f"  Cookie       : {ck_preview}")
            print(f"  CSRF Token   : {csrf_preview}")
            print(f"  Domain       : {d.get('domain') or '<none>'}")
            print(f"  Last Synced  : {d.get('last_sync') or '<never>'}")
            print(f"  Source       : {d.get('source') or '<none>'}")
        print("=" * 60)
        return 0

def get_actor_session(
    actor: str,
    watchdog_url: str = "http://127.0.0.1:8998",
    storage_path: str = DEFAULT_STORAGE,
) -> dict[str, Any]:
    """Client utility for VerumX8 tools to fetch live credentials for Actor A or Actor B.
    First attempts to query local Watchdog daemon. If daemon is unreachable, falls back to reading sessions.json.
    """
    try:
        req = urllib.request.Request(f"{watchdog_url}/session?actor={actor}", method="GET")
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
    except Exception:
        pass

    # Fallback to local storage file
    store = SessionStore(filepath=storage_path)
    return store.get_actor(actor)


if __name__ == "__main__":
    raise SystemExit(main())
