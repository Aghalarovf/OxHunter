#!/usr/bin/env python3
"""Fail-closed HTTP choke: when loopback intercept is up, all helper traffic goes through it.

Does not hunt. Missing proxy is not an error — callers proceed direct (TOOL-ABSENT at probe).
"""
from __future__ import annotations

import os
import socket
import urllib.request
from typing import Any
from urllib.parse import urlparse

_LOCAL = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
_SKIP_PORTS = {9876, 1337, 8090, 9090}  # MCP / REST, not HTTP intercept
_PROBE_PORTS = (8080, 8081, 8082, 8888, 8083)


def port_open(host: str = "127.0.0.1", port: int = 8080, timeout: float = 0.15) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def configured_listen() -> tuple[str, int] | None:
    """BURP_PROXY / VERUMX8_PROXY, else first open intercept port (not MCP/REST)."""
    raw = (os.environ.get("BURP_PROXY") or os.environ.get("VERUMX8_PROXY") or "").strip()
    if raw:
        parsed = urlparse(raw if "://" in raw else "http://" + raw)
        host = parsed.hostname or "127.0.0.1"
        port = int(parsed.port or 8080)
        return host, port
    for port in _PROBE_PORTS:
        if port in _SKIP_PORTS:
            continue
        if port_open("127.0.0.1", port):
            return "127.0.0.1", port
    return None


def proxy_url(host: str = "127.0.0.1", port: int = 8080) -> str | None:
    listen = configured_listen()
    if listen:
        h, p = listen
        if port_open(h, p):
            return f"http://{h}:{p}"
        return None
    if port_open(host, port):
        return f"http://{host}:{port}"
    return None


def proxy_for_request(url: str) -> str | None:
    """Choke non-loopback URLs through Burp/Caido intercept. Local fixtures stay direct."""
    p = proxy_url()
    if not p:
        return None
    host = (urlparse(url or "").hostname or "").lower()
    if host in _LOCAL or host.endswith(".localhost"):
        return None
    return p


def build_opener(*handlers: Any, url: str = "") -> urllib.request.OpenerDirector:
    """ProxyHandler first when an intercept port is up and the URL is not loopback."""
    chain: list[Any] = []
    p = proxy_for_request(url) if url else None
    if p:
        chain.append(urllib.request.ProxyHandler({"http": p, "https": p}))
    chain.extend(handlers)
    return urllib.request.build_opener(*chain)
