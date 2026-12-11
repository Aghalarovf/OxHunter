"""Strict Scope Engine aligned with VerumX8 guardian_scope.py.

Enforces:
- Per-engagement in_scope_domains, out_of_scope_domains, in_scope_cidrs, out_of_scope_paths
- Blocking of loopback/private/cloud-metadata IPs unless allow_local_lab=True
- DNS resolution SSRF defense (blocks hostnames resolving to internal/metadata IPs)
- Blocking of destructive collection DELETE requests (normalized path depth < 2)
"""
from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import posixpath
import socket
from typing import Iterable
from urllib.parse import urlparse

from .models import EngagementPolicy, GuardrailDecision

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Cloud metadata networks (AWS/GCP/Azure/Alibaba/Oracle link-local metadata)
CLOUD_METADATA_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

# Loopback / RFC1918 / Link-local / Unspecified internal networks
INTERNAL_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

LOCAL_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "host.docker.internal",
        "gateway.docker.internal",
    }
)


def _unwrap_ip(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_ip_literal(host: str) -> IPAddress | None:
    """Parse standard IPv4/IPv6 literals as well as obfuscated IPv4 (decimal/hex/short)."""
    cleaned = (host or "").strip().strip("[]").rstrip(".")
    if not cleaned:
        return None
    try:
        return _unwrap_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        pass
    # Catch non-canonical IPv4 literals like 2130706433, 0x7f000001, 127.1
    if all(ch in "0123456789abcdefABCDEFxX." for ch in cleaned):
        try:
            packed = socket.inet_aton(cleaned)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def is_cloud_metadata_ip(ip: IPAddress) -> bool:
    unwrapped = _unwrap_ip(ip)
    return any(unwrapped in net for net in CLOUD_METADATA_NETWORKS)


def is_internal_ip(ip: IPAddress) -> bool:
    unwrapped = _unwrap_ip(ip)
    return any(unwrapped in net for net in INTERNAL_NETWORKS)


def normalize_domain_pattern(raw: str) -> str:
    """Normalize a domain or URL scope entry into a lowercase host/wildcard pattern."""
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        text = (parsed.hostname or "").lower()
    else:
        # Strip path if present
        text = text.split("/", 1)[0]
        # Strip port for non-IPv6 entries
        if text.startswith("[") and "]" in text:
            text = text[1 : text.index("]")]
        elif text.count(":") == 1:
            text = text.split(":", 1)[0]
    return text.rstrip(".")


def _domain_matches(host: str, pattern: str) -> bool:
    pat = normalize_domain_pattern(pattern)
    if not pat:
        return False
    h = host.lower().strip("[]").rstrip(".")
    if pat.startswith("*."):
        base = pat[2:]
        return h == base or h.endswith("." + base)
    if "*" in pat:
        return fnmatch.fnmatch(h, pat)
    # Aligned with guardian_scope.py: exact match or subdomain match
    return h == pat or h.endswith("." + pat)


def _parse_cidrs(cidrs: Iterable[str]) -> list[IPNetwork]:
    nets: list[IPNetwork] = []
    for raw in cidrs:
        text = (raw or "").strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return nets


def _ip_in_networks(ip: IPAddress, networks: Iterable[IPNetwork]) -> bool:
    unwrapped = _unwrap_ip(ip)
    for net in networks:
        if unwrapped.version == net.version and unwrapped in net:
            return True
    return False


def normalize_path(raw_path: str) -> str:
    """Normalize URL path to prevent traversal/double-slash bypasses."""
    path = (raw_path or "/").split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    norm = posixpath.normpath(path)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def path_depth(raw_path: str) -> int:
    norm = normalize_path(raw_path)
    segments = [seg for seg in norm.split("/") if seg]
    return len(segments)


def _path_matches_out_of_scope(raw_path: str, out_paths: Iterable[str]) -> bool:
    norm = normalize_path(raw_path)
    raw_clean = (raw_path or "/").split("?", 1)[0]
    for pattern in out_paths:
        pat = (pattern or "").strip()
        if not pat:
            continue
        if "*" in pat:
            if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(raw_clean, pat):
                return True
        else:
            norm_pat = normalize_path(pat)
            if norm == norm_pat or norm.startswith(norm_pat.rstrip("/") + "/"):
                return True
            if raw_clean.startswith(pat):
                return True
    return False


class ScopeEngine:
    """Deterministic scope and SSRF validator for every outbound proxy request."""

    def __init__(self, dns_check_enabled: bool = True) -> None:
        self.dns_check_enabled = dns_check_enabled

    def evaluate_sync(
        self,
        policy: EngagementPolicy,
        url: str,
        method: str = "GET",
        resolved_ips: list[IPAddress] | None = None,
    ) -> GuardrailDecision:
        raw_url = (url or "").strip()
        if not raw_url:
            return GuardrailDecision(
                allowed=False,
                reason="empty-url",
                status_code=403,
                detail="Request URL is empty.",
            )

        meth = (method or "GET").upper()
        parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
        host = (parsed.hostname or "").lower().strip("[]").rstrip(".")
        path = parsed.path or "/"

        if not host:
            return GuardrailDecision(
                allowed=False,
                reason="no-host",
                status_code=403,
                detail="Request URL has no valid hostname.",
            )

        # 1. Destructive collection DELETE block (aligned with guardian_scope.py: depth < 2)
        if meth == "DELETE" and path_depth(path) < 2:
            return GuardrailDecision(
                allowed=False,
                reason="destructive-collection-delete",
                status_code=403,
                detail=f"Blocked destructive collection DELETE on path '{path}' (depth < 2).",
            )

        # 2. Out-of-scope path check
        if policy.out_of_scope_paths and _path_matches_out_of_scope(
            path, policy.out_of_scope_paths
        ):
            return GuardrailDecision(
                allowed=False,
                reason="scope-out-path",
                status_code=403,
                detail=f"Path '{path}' matches out_of_scope_paths.",
            )

        in_cidrs = _parse_cidrs(policy.in_scope_cidrs)
        explicit_in_domains = {
            normalize_domain_pattern(d) for d in policy.in_scope_domains if d.strip()
        }

        # 3. Cloud metadata hostnames & IPs (ALWAYS blocked unless explicitly allowlisted)
        if host in METADATA_HOSTNAMES or host.endswith(".metadata.internal"):
            if host not in explicit_in_domains:
                return GuardrailDecision(
                    allowed=False,
                    reason="internal-ip-blocked",
                    status_code=403,
                    detail=f"Blocked cloud metadata host '{host}'.",
                )

        ip_literal = parse_ip_literal(host)

        # 4. Internal / loopback / private / metadata IP blocking
        ips_to_check: list[IPAddress] = []
        if ip_literal is not None:
            ips_to_check.append(ip_literal)
        if resolved_ips:
            ips_to_check.extend(resolved_ips)

        if not policy.allow_local_lab:
            if host in LOCAL_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
                return GuardrailDecision(
                    allowed=False,
                    reason="internal-ip-blocked",
                    status_code=403,
                    detail=f"Blocked internal/loopback hostname '{host}' (allow_local_lab is false).",
                )
            for ip in ips_to_check:
                if is_cloud_metadata_ip(ip):
                    return GuardrailDecision(
                        allowed=False,
                        reason="internal-ip-blocked",
                        status_code=403,
                        detail=f"Blocked cloud metadata IP '{ip}'.",
                    )
                if is_internal_ip(ip):
                    return GuardrailDecision(
                        allowed=False,
                        reason="internal-ip-blocked",
                        status_code=403,
                        detail=f"Blocked private/loopback IP '{ip}' (allow_local_lab is false).",
                    )
        else:
            # Even when allow_local_lab=True, still block cloud metadata IPs
            # unless explicitly included in in_scope_domains or in_scope_cidrs.
            for ip in ips_to_check:
                if is_cloud_metadata_ip(ip):
                    explicitly_allowed = (
                        str(ip) in explicit_in_domains or _ip_in_networks(ip, in_cidrs)
                    )
                    if not explicitly_allowed:
                        return GuardrailDecision(
                            allowed=False,
                            reason="internal-ip-blocked",
                            status_code=403,
                            detail=f"Blocked cloud metadata IP '{ip}' even in local lab mode.",
                        )

        # 5. Out-of-scope domain check (takes strict precedence over in_scope)
        for out_pat in policy.out_of_scope_domains:
            if _domain_matches(host, out_pat):
                return GuardrailDecision(
                    allowed=False,
                    reason="scope-out",
                    status_code=403,
                    detail=f"Host '{host}' matches out_of_scope_domains pattern '{out_pat}'.",
                )

        # 6. In-scope check (domains or CIDRs must explicitly allow the target)
        in_scope_match = False
        for in_pat in policy.in_scope_domains:
            if _domain_matches(host, in_pat):
                in_scope_match = True
                break

        if not in_scope_match and in_cidrs:
            for ip in ips_to_check:
                if _ip_in_networks(ip, in_cidrs):
                    in_scope_match = True
                    break

        if not in_scope_match:
            return GuardrailDecision(
                allowed=False,
                reason="out-of-scope",
                status_code=403,
                detail=f"Host '{host}' is not in engagement in_scope_domains or in_scope_cidrs.",
            )

        return GuardrailDecision(
            allowed=True,
            reason="in-scope",
            status_code=200,
            detail=f"Host '{host}' permitted by engagement scope.",
        )

    async def evaluate(
        self,
        policy: EngagementPolicy,
        url: str,
        method: str = "GET",
    ) -> GuardrailDecision:
        """Async scope check with DNS resolution guard against internal-IP rebinding."""
        raw_url = (url or "").strip()
        parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
        host = (parsed.hostname or "").lower().strip("[]").rstrip(".")

        resolved_ips: list[IPAddress] = []
        if (
            self.dns_check_enabled
            and host
            and parse_ip_literal(host) is None
            and host not in LOCAL_HOSTNAMES
            and host not in METADATA_HOSTNAMES
        ):
            resolved_ips = await self._resolve_host(host)

        return self.evaluate_sync(
            policy=policy,
            url=url,
            method=method,
            resolved_ips=resolved_ips,
        )

    async def _resolve_host(self, host: str) -> list[IPAddress]:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
                timeout=1.5,
            )
        except (OSError, asyncio.TimeoutError):
            return []

        ips: list[IPAddress] = []
        seen: set[str] = set()
        for _, _, _, _, sockaddr in infos:
            addr = sockaddr[0]
            if addr in seen:
                continue
            seen.add(addr)
            ip_obj = parse_ip_literal(addr)
            if ip_obj is not None:
                ips.append(ip_obj)
        return ips
