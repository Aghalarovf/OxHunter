#!/usr/bin/env python3
"""
OxHunter Sandbox Tool Wrapper (tool_wrapper.py)

Hardened execution gate inside the isolated `verumx-runner` container:
  1. Forces VERUMX8_PROXY, HTTP_PROXY, HTTPS_PROXY, http_proxy, https_proxy,
     and ALL_PROXY to `http://safety-proxy:8888` (and clears NO_PROXY).
  2. Rejects forbidden brute-force / DoS / flood tools (hydra, medusa,
     slowloris, hping3, ab, wrk, siege, masscan, zmap, etc.).
  3. Sanitizes CLI arguments:
       - Blocks flood / aggressive / unlimited-rate flags.
       - Enforces strict concurrency/thread cap (<= MAX_THREADS, default 10)
         and rate-limit cap (<= MAX_RATE_LIMIT, default 10 RPS).
       - Blocks proxy-bypass flags (--no-proxy, --noproxy) or custom proxy
         overrides not pointing to safety-proxy:8888.
       - Automatically injects safe proxy flags for OxSpaSidecar.py, httpx,
         and katana when omitted.
       - Blocks cloud metadata SSRF destinations (169.254.169.254,
         metadata.google.internal) and collection-level DELETE in curl.
  4. Enforces bounded execution timeouts (default 120s, hard cap 600s).

Exit codes:
  - 126: Policy violation (blocked before execution)
  - 124: Execution timed out
  - <rc>: Underlying command exit code
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from typing import Mapping, Sequence
from urllib.parse import urlparse

ENFORCED_PROXY_URL = "http://safety-proxy:8888"
DEFAULT_TIMEOUT_SEC = 120
MAX_TIMEOUT_SEC = 600
MAX_THREADS = 10
MAX_RATE_LIMIT = 10
MAX_SPA_PAGES = 50
MAX_SPA_DEPTH = 4

POLICY_BLOCK_EXIT_CODE = 126
TIMEOUT_EXIT_CODE = 124

# Strictly forbidden brute-force, credential-stuffing, and DoS/flood binaries.
FORBIDDEN_BINARIES = frozenset(
    {
        "hydra",
        "thc-hydra",
        "medusa",
        "ncrack",
        "patator",
        "crowbar",
        "john",
        "hashcat",
        "wfuzz",
        "slowloris",
        "hping",
        "hping3",
        "ab",
        "wrk",
        "siege",
        "vegeta",
        "hey",
        "locust",
        "bombardier",
        "masscan",
        "zmap",
        "t50",
        "goldeneye",
        "xerxes",
        "loic",
        "hoic",
        "tsunami",
    }
)

# Flags that indicate flooding, rate-limit disabling, or DoS behavior.
FORBIDDEN_FLAGS = frozenset(
    {
        "--flood",
        "--aggressive",
        "--insane",
        "-t5",
        "--no-rate-limit",
        "--unlimited",
        "--disable-rate-limit",
        "--stress",
        "--dos",
        "--ddos",
    }
)

# Proxy bypass flags that must never be passed inside the sandbox.
PROXY_BYPASS_FLAGS = frozenset(
    {
        "--no-proxy",
        "--noproxy",
        "--disable-proxy",
        "--direct",
    }
)

# Flags that specify proxy destination (value MUST equal ENFORCED_PROXY_URL).
PROXY_OVERRIDE_FLAGS = frozenset(
    {
        "-x",
        "--proxy",
        "-proxy",
        "-http-proxy",
        "--http-proxy",
        "--socks5",
        "--socks4",
        "--socks4a",
        "--socks5-hostname",
    }
)

# Flags carrying thread / concurrency counts (capped at MAX_THREADS).
THREAD_FLAGS = frozenset(
    {
        "-t",
        "--t",
        "--threads",
        "-threads",
        "-c",
        "--concurrency",
        "-concurrency",
        "-p",
        "--parallel",
        "-parallel",
        "-w",
        "--workers",
        "-workers",
        "--max-parallel",
    }
)

# Flags carrying requests-per-second rate limits (capped at MAX_RATE_LIMIT).
RATE_FLAGS = frozenset(
    {
        "-rl",
        "--rl",
        "-rate-limit",
        "--rate-limit",
        "--rps",
        "-rps",
        "--max-rate",
    }
)

# Cloud metadata hosts always denied directly at argument level.
BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
    }
)

SHELL_BINARIES = frozenset({"sh", "bash", "dash", "zsh", "ash"})


class PolicyViolationError(Exception):
    """Raised when a sandbox command violates OxHunter safety guardrails."""

    def __init__(self, reason: str, code: str = "sandbox-policy-blocked") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


@dataclass(frozen=True)
class PreparedCommand:
    argv: list[str]
    env: dict[str, str]
    timeout_sec: int


def _normalize_bin_name(token: str) -> str:
    """Extract lowercase basename from a POSIX or Windows binary path."""
    cleaned = token.strip().strip('"').strip("'").replace("\\", "/")
    base = posixpath.basename(cleaned).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _split_flag_value(arg: str) -> tuple[str, str | None]:
    """Split '--flag=value' into ('--flag', 'value'); otherwise (arg, None)."""
    if arg.startswith("-") and "=" in arg:
        flag, val = arg.split("=", 1)
        return flag, val
    return arg, None


def _parse_positive_int(raw: str, flag_name: str) -> int:
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise PolicyViolationError(
            f"Non-integer value {raw!r} supplied to {flag_name}",
            code="invalid-numeric-flag",
        ) from exc
    if val <= 0:
        raise PolicyViolationError(
            f"Non-positive value {val} supplied to {flag_name}",
            code="invalid-numeric-flag",
        )
    return val


def _extract_urls(args: Sequence[str]) -> list[str]:
    urls: list[str] = []
    for tok in args:
        if "://" in tok:
            # Handle --url=http://... or plain http://...
            _, eq_val = _split_flag_value(tok)
            candidate = eq_val if eq_val is not None else tok
            if "://" in candidate:
                urls.append(candidate)
    return urls


def _validate_shell_subcommand(shell_args: Sequence[str]) -> None:
    """Inspect `bash -c ...` command strings for forbidden binaries or flags."""
    for idx, arg in enumerate(shell_args):
        if arg in ("-c", "-lc") and idx + 1 < len(shell_args):
            cmd_str = shell_args[idx + 1]
            # Split on common shell separators to check embedded commands.
            segments = re.split(r"[;&|\n]+", cmd_str)
            for seg in segments:
                seg = seg.strip()
                if not seg:
                    continue
                try:
                    tokens = shlex.split(seg)
                except ValueError:
                    tokens = seg.split()
                if not tokens:
                    continue
                first_bin = _normalize_bin_name(tokens[0])
                if first_bin in FORBIDDEN_BINARIES:
                    raise PolicyViolationError(
                        f"Forbidden brute-force/DoS binary in shell command: {first_bin}",
                        code="forbidden-binary",
                    )
                for tok in tokens:
                    low = tok.lower()
                    if low in FORBIDDEN_FLAGS:
                        raise PolicyViolationError(
                            f"Forbidden flood/aggressive flag in shell command: {tok}",
                            code="forbidden-flag",
                        )
                    if low in PROXY_BYPASS_FLAGS:
                        raise PolicyViolationError(
                            f"Proxy bypass flag is forbidden inside sandbox: {tok}",
                            code="proxy-bypass-blocked",
                        )


def build_enforced_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an environment dictionary with Safety Proxy unconditionally enforced."""
    env = dict(base_env if base_env is not None else os.environ)
    env["HTTP_PROXY"] = ENFORCED_PROXY_URL
    env["HTTPS_PROXY"] = ENFORCED_PROXY_URL
    env["http_proxy"] = ENFORCED_PROXY_URL
    env["https_proxy"] = ENFORCED_PROXY_URL
    env["ALL_PROXY"] = ENFORCED_PROXY_URL
    env["VERUMX8_PROXY"] = ENFORCED_PROXY_URL
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    return env


def sanitize_command(
    argv: Sequence[str],
    *,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
    base_env: Mapping[str, str] | None = None,
) -> PreparedCommand:
    """Validate and sanitize a command before execution in the sandbox."""
    if not argv:
        raise PolicyViolationError("Empty command", code="empty-command")

    if timeout_sec <= 0 or timeout_sec > MAX_TIMEOUT_SEC:
        raise PolicyViolationError(
            f"Timeout {timeout_sec}s outside allowed range [1, {MAX_TIMEOUT_SEC}]",
            code="invalid-timeout",
        )

    cmd_list = [str(a) for a in argv]
    binary = _normalize_bin_name(cmd_list[0])

    # 1. Block forbidden brute-force & DoS binaries.
    if binary in FORBIDDEN_BINARIES:
        raise PolicyViolationError(
            f"Execution of forbidden brute-force/DoS tool is blocked: {binary}",
            code="forbidden-binary",
        )

    # Also inspect `python -m <tool>` or `env <tool>` wrappers.
    if binary == "env":
        for tok in cmd_list[1:]:
            if "=" not in tok and not tok.startswith("-"):
                inner_bin = _normalize_bin_name(tok)
                if inner_bin in FORBIDDEN_BINARIES:
                    raise PolicyViolationError(
                        f"Execution of forbidden tool via env is blocked: {inner_bin}",
                        code="forbidden-binary",
                    )
                break

    if binary in SHELL_BINARIES:
        _validate_shell_subcommand(cmd_list[1:])

    # Detect if invoking OxSpaSidecar.py via python3
    is_spa_sidecar = any(
        _normalize_bin_name(tok) == "oxspasidecar.py" for tok in cmd_list
    )

    # 2. Inspect flags and arguments.
    has_explicit_proxy_flag = False
    is_curl_delete = False
    i = 1
    while i < len(cmd_list):
        raw_arg = cmd_list[i]
        flag, eq_val = _split_flag_value(raw_arg)
        low_flag = flag.lower()

        # Forbidden flood / DoS flags
        if low_flag in FORBIDDEN_FLAGS:
            raise PolicyViolationError(
                f"Flood or aggressive flag is forbidden: {raw_arg}",
                code="forbidden-flag",
            )

        # Short -f flood flag on ping / network utilities
        if binary in ("ping", "ping6", "fping") and raw_arg == "-f":
            raise PolicyViolationError(
                "Flood ping (-f) is forbidden inside sandbox",
                code="forbidden-flag",
            )

        # Proxy bypass flags
        if low_flag in PROXY_BYPASS_FLAGS:
            raise PolicyViolationError(
                f"Proxy bypass flag is forbidden inside sandbox: {raw_arg}",
                code="proxy-bypass-blocked",
            )

        # Proxy override flags — must point strictly to safety-proxy:8888
        # Note: `-x` is proxy (lowercase only); uppercase `-X` is curl HTTP method.
        if (
            flag == "-x"
            or (binary == "curl" and flag.startswith("-x") and len(flag) > 2)
            or (low_flag != "-x" and low_flag in PROXY_OVERRIDE_FLAGS)
        ):
            if binary == "curl" and flag.startswith("-x") and len(flag) > 2 and eq_val is None:
                proxy_val = flag[2:]
            else:
                proxy_val = eq_val
            if proxy_val is None:
                if i + 1 >= len(cmd_list):
                    raise PolicyViolationError(
                        f"Missing value for proxy flag {raw_arg}",
                        code="invalid-proxy-flag",
                    )
                proxy_val = cmd_list[i + 1]
                i += 1
            normalized_proxy = proxy_val.strip().rstrip("/")
            if normalized_proxy != ENFORCED_PROXY_URL:
                raise PolicyViolationError(
                    f"Custom proxy {proxy_val!r} is forbidden; must use {ENFORCED_PROXY_URL}",
                    code="proxy-override-blocked",
                )
            has_explicit_proxy_flag = True

        # Thread / concurrency limits
        elif low_flag in THREAD_FLAGS:
            # Avoid false positive on curl `-w` (write-out format string)
            if binary == "curl" and low_flag == "-w":
                i += 1
                continue
            val_str = eq_val
            if val_str is None:
                if i + 1 < len(cmd_list):
                    val_str = cmd_list[i + 1]
                    i += 1
            if val_str is not None:
                # Only validate numeric values (e.g., `-t` in some tools might be non-numeric,
                # except for known recon tools where it is strictly threads/concurrency).
                if val_str.lstrip("+-").isdigit() or binary in (
                    "httpx",
                    "katana",
                    "subfinder",
                    "ffuf",
                    "nuclei",
                ):
                    num = _parse_positive_int(val_str, flag)
                    if num > MAX_THREADS:
                        raise PolicyViolationError(
                            f"Concurrency/thread value {num} exceeds sandbox cap of {MAX_THREADS} ({flag})",
                            code="excessive-threads",
                        )

        # Rate-limit / RPS caps
        elif low_flag in RATE_FLAGS:
            val_str = eq_val
            if val_str is None:
                if i + 1 >= len(cmd_list):
                    raise PolicyViolationError(
                        f"Missing value for rate-limit flag {flag}",
                        code="invalid-rate-limit",
                    )
                val_str = cmd_list[i + 1]
                i += 1
            rps = _parse_positive_int(val_str, flag)
            if rps > MAX_RATE_LIMIT:
                raise PolicyViolationError(
                    f"Rate limit {rps} RPS exceeds sandbox cap of {MAX_RATE_LIMIT} RPS ({flag})",
                    code="excessive-rate-limit",
                )

        # OxSpaSidecar crawl caps
        elif is_spa_sidecar and low_flag == "--max-pages":
            val_str = eq_val if eq_val is not None else (cmd_list[i + 1] if i + 1 < len(cmd_list) else None)
            if eq_val is None and val_str is not None:
                i += 1
            if val_str is not None:
                pages = _parse_positive_int(val_str, flag)
                if pages > MAX_SPA_PAGES:
                    raise PolicyViolationError(
                        f"OxSpaSidecar --max-pages {pages} exceeds sandbox cap of {MAX_SPA_PAGES}",
                        code="excessive-crawl-scope",
                    )
        elif is_spa_sidecar and low_flag == "--max-depth":
            val_str = eq_val if eq_val is not None else (cmd_list[i + 1] if i + 1 < len(cmd_list) else None)
            if eq_val is None and val_str is not None:
                i += 1
            if val_str is not None:
                depth = _parse_positive_int(val_str, flag)
                if depth > MAX_SPA_DEPTH:
                    raise PolicyViolationError(
                        f"OxSpaSidecar --max-depth {depth} exceeds sandbox cap of {MAX_SPA_DEPTH}",
                        code="excessive-crawl-scope",
                    )

        # Track curl DELETE requests (-X DELETE, -XDELETE, -X=DELETE, --request DELETE, --request=DELETE)
        if binary == "curl":
            if raw_arg in ("-X", "--request"):
                if i + 1 < len(cmd_list) and cmd_list[i + 1].upper() == "DELETE":
                    is_curl_delete = True
            elif raw_arg.startswith("-X") and len(raw_arg) > 2:
                attached_method = raw_arg[2:].lstrip("=").upper()
                if attached_method == "DELETE":
                    is_curl_delete = True
            elif raw_arg.startswith("--request=") and raw_arg.split("=", 1)[1].upper() == "DELETE":
                is_curl_delete = True

        i += 1

    # 3. Inspect target URLs for cloud metadata SSRF or collection-level DELETE.
    for url in _extract_urls(cmd_list[1:]):
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host in BLOCKED_METADATA_HOSTS:
            raise PolicyViolationError(
                f"Direct access to cloud metadata host is blocked: {host}",
                code="metadata-ssrf-blocked",
            )
        if is_curl_delete:
            segments = [s for s in (parsed.path or "").split("/") if s]
            if len(segments) < 2:
                raise PolicyViolationError(
                    f"Destructive collection-level DELETE blocked on path {parsed.path or '/'}",
                    code="collection-delete-blocked",
                )

    # 4. Enforce explicit proxy arguments for tools that may ignore env vars.
    if is_spa_sidecar and not has_explicit_proxy_flag:
        cmd_list.extend(["--proxy", ENFORCED_PROXY_URL])
    elif binary == "httpx" and not has_explicit_proxy_flag:
        cmd_list.extend(["-http-proxy", ENFORCED_PROXY_URL])
    elif binary == "katana" and not has_explicit_proxy_flag:
        cmd_list.extend(["-proxy", ENFORCED_PROXY_URL])

    return PreparedCommand(
        argv=cmd_list,
        env=build_enforced_env(base_env),
        timeout_sec=timeout_sec,
    )


def _emit_block(err: PolicyViolationError) -> None:
    payload = {
        "event": "sandbox_policy_block",
        "code": err.code,
        "reason": err.reason,
        "enforced_proxy": ENFORCED_PROXY_URL,
    }
    sys.stderr.write(f"[OXHUNTER-SANDBOX-BLOCK] {json.dumps(payload)}\n")
    sys.stderr.flush()


def main(cli_args: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if cli_args is None else cli_args)
    timeout_sec = DEFAULT_TIMEOUT_SEC
    dry_run = False

    # Parse wrapper options before `--` (or before first non-wrapper token).
    idx = 0
    while idx < len(raw):
        tok = raw[idx]
        if tok == "--":
            idx += 1
            break
        if tok == "--timeout" and idx + 1 < len(raw):
            try:
                timeout_sec = int(raw[idx + 1])
            except ValueError:
                _emit_block(PolicyViolationError(f"Invalid --timeout value: {raw[idx + 1]}", "invalid-timeout"))
                return POLICY_BLOCK_EXIT_CODE
            idx += 2
            continue
        if tok.startswith("--timeout="):
            try:
                timeout_sec = int(tok.split("=", 1)[1])
            except ValueError:
                _emit_block(PolicyViolationError(f"Invalid --timeout value: {tok}", "invalid-timeout"))
                return POLICY_BLOCK_EXIT_CODE
            idx += 1
            continue
        if tok == "--dry-run":
            dry_run = True
            idx += 1
            continue
        break

    target_cmd = raw[idx:]
    try:
        prepared = sanitize_command(target_cmd, timeout_sec=timeout_sec)
    except PolicyViolationError as err:
        _emit_block(err)
        return POLICY_BLOCK_EXIT_CODE

    if dry_run:
        summary = {
            "status": "allowed",
            "argv": prepared.argv,
            "timeout_sec": prepared.timeout_sec,
            "VERUMX8_PROXY": prepared.env["VERUMX8_PROXY"],
            "HTTP_PROXY": prepared.env["HTTP_PROXY"],
            "HTTPS_PROXY": prepared.env["HTTPS_PROXY"],
            "NO_PROXY": prepared.env["NO_PROXY"],
        }
        sys.stdout.write(json.dumps(summary) + "\n")
        return 0

    try:
        proc = subprocess.run(
            prepared.argv,
            env=prepared.env,
            timeout=prepared.timeout_sec,
            check=False,
        )
        return proc.returncode
    except subprocess.TimeoutExpired:
        sys.stderr.write(
            f"[OXHUNTER-SANDBOX-TIMEOUT] Command exceeded {prepared.timeout_sec}s timeout and was terminated.\n"
        )
        sys.stderr.flush()
        return TIMEOUT_EXIT_CODE
    except FileNotFoundError:
        sys.stderr.write(f"[OXHUNTER-SANDBOX-ERROR] Executable not found: {prepared.argv[0]}\n")
        sys.stderr.flush()
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
