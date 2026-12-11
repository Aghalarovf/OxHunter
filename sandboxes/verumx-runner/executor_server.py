#!/usr/bin/env python3
"""
OxHunter Isolated Sandbox Executor Server (executor_server.py)

Lightweight Python 3 stdlib HTTP server running inside `verumx-runner`
(default 0.0.0.0:9000, non-root `oxhunter`, attached exclusively to the
`internal: true` network `oxhunter_sandbox_net` — NO docker.sock required).

Endpoints (all require `X-OxHunter-Sandbox-Token` matching `SANDBOX_EXEC_TOKEN`):
  - GET  /health
      Dynamically probes installed tools and returns real availability booleans.
  - POST /exec
      Runs an arbitrary argv strictly through `tool_wrapper.py` inside
      `/workspace/engagements/<engagement_slug>` with forced Safety Proxy egress
      (`VERUMX8_PROXY=http://safety-proxy:8888`) and tracks active child PIDs.
  - POST /kill/{engagement_id}
      Immediately terminates (`SIGKILL`) all active child processes for the
      specified engagement.
"""
from __future__ import annotations

from dataclasses import dataclass
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import unquote, urlparse

ENFORCED_PROXY_URL = "http://safety-proxy:8888"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 9000
DEFAULT_TIMEOUT_SECONDS = 120
MAX_TIMEOUT_SECONDS = 1800
MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MB
MAX_STREAM_BYTES = 512 * 1024  # 512 KB per stdout/stderr stream
POLICY_BLOCK_EXIT_CODE = 126
TIMEOUT_EXIT_CODE = 124

SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Environment variables that callers are NEVER allowed to override via env_overrides.
PROTECTED_ENV_KEYS = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "VERUMX8_PROXY",
        "NO_PROXY",
        "SANDBOX_EXEC_TOKEN",
        "OXHUNTER_ENGAGEMENT_ID",
        "PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
    }
)


@dataclass(frozen=True)
class ExecutorConfig:
    token: str
    tool_wrapper_path: Path
    engagements_dir: Path
    verumx8_root: Path
    oxspa_sidecar: Path
    enforced_proxy_url: str = ENFORCED_PROXY_URL
    unrestricted_exec: bool = False


def probe_tools(verumx8_root: Path, oxspa_sidecar: Path) -> dict[str, bool]:
    """Dynamically probe tool availability at runtime (zero hardcoded booleans)."""
    return {
        "subfinder": shutil.which("subfinder") is not None,
        "httpx": shutil.which("httpx") is not None,
        "katana": shutil.which("katana") is not None,
        "interactsh_client": shutil.which("interactsh-client") is not None,
        "curl": shutil.which("curl") is not None,
        "jq": shutil.which("jq") is not None,
        "git": shutil.which("git") is not None,
        "go": shutil.which("go") is not None,
        "pip": shutil.which("pip") is not None or shutil.which("pip3") is not None,
        "apt_get": shutil.which("apt-get") is not None,
        "bash": shutil.which("bash") is not None,
        "playwright": importlib.util.find_spec("playwright") is not None,
        "dom_inspector": Path("/opt/sandbox/dom_inspector.py").is_file()
        or (Path(__file__).resolve().parent / "dom_inspector.py").is_file(),
        "verumx8": (verumx8_root / "SKILL.md").is_file() or (verumx8_root / "scripts").is_dir(),
        "oxspa_sidecar": oxspa_sidecar.is_file(),
    }


def sanitize_slug(raw_slug: str) -> str:
    """Validate engagement_slug strictly against path traversal."""
    slug = (raw_slug or "").strip()
    if not slug or ".." in slug or "/" in slug or "\\" in slug or not SLUG_RE.match(slug):
        raise ValueError(f"Invalid engagement_slug: {raw_slug!r}")
    return slug


def _truncate_text(raw: bytes | str | None, limit: int = MAX_STREAM_BYTES) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        if len(raw) > limit:
            return raw[:limit].decode("utf-8", errors="replace") + "\n...[truncated]"
        return raw.decode("utf-8", errors="replace")
    if len(raw) > limit:
        return raw[:limit] + "\n...[truncated]"
    return raw


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Force-kill a subprocess and its process group cleanly."""
    if proc.poll() is not None:
        return
    if os.name == "posix":
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


class ProcessRegistry:
    """Thread-safe registry tracking active child subprocesses per engagement_id."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_engagement: dict[str, set[subprocess.Popen[bytes]]] = {}

    def register(self, engagement_id: str, proc: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._by_engagement.setdefault(engagement_id, set()).add(proc)

    def unregister(self, engagement_id: str, proc: subprocess.Popen[bytes]) -> None:
        with self._lock:
            bucket = self._by_engagement.get(engagement_id)
            if bucket is not None:
                bucket.discard(proc)
                if not bucket:
                    self._by_engagement.pop(engagement_id, None)

    def kill_engagement(self, engagement_id: str) -> list[int]:
        with self._lock:
            procs = list(self._by_engagement.get(engagement_id, ()))
        killed_pids: list[int] = []
        for proc in procs:
            if proc.poll() is None:
                pid = proc.pid
                _terminate_process_tree(proc)
                killed_pids.append(pid)
        return killed_pids


def build_child_env(
    engagement_id: str,
    enforced_proxy_url: str,
    env_overrides: dict[str, Any] | None = None,
    unrestricted_exec: bool = False,
) -> dict[str, str]:
    """Construct child subprocess env (enforces proxy in strict mode; free container execution in unrestricted mode)."""
    env = dict(os.environ)
    # Never leak the executor auth token into sandboxed tool child processes.
    env.pop("SANDBOX_EXEC_TOKEN", None)

    if env_overrides:
        for k, v in env_overrides.items():
            key = str(k).strip()
            if not key:
                continue
            if not unrestricted_exec and key.upper() in PROTECTED_ENV_KEYS:
                continue
            if key.upper() == "SANDBOX_EXEC_TOKEN":
                continue
            env[key] = str(v)

    env["OXHUNTER_ENGAGEMENT_ID"] = engagement_id
    env["VERUMX8_PROXY"] = enforced_proxy_url
    if not unrestricted_exec:
        env["HTTP_PROXY"] = enforced_proxy_url
        env["HTTPS_PROXY"] = enforced_proxy_url
        env["http_proxy"] = enforced_proxy_url
        env["https_proxy"] = enforced_proxy_url
        env["ALL_PROXY"] = enforced_proxy_url
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
    return env


class SandboxExecutorServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], config: ExecutorConfig) -> None:
        self.config = config
        self.registry = ProcessRegistry()
        super().__init__(server_address, SandboxRequestHandler)


class SandboxRequestHandler(BaseHTTPRequestHandler):
    server: SandboxExecutorServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        sys.stderr.write(f"[oxhunter-sandbox-exec] {self.address_string()} - {format % args}\n")
        sys.stderr.flush()

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drain_unread_body(self) -> None:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return
        try:
            length = int(raw_len)
        except ValueError:
            return
        if 0 < length <= MAX_REQUEST_BODY_BYTES:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _authenticate(self) -> bool:
        expected = self.server.config.token
        provided = self.headers.get("X-OxHunter-Sandbox-Token", "")
        if not expected or not provided or not hmac.compare_digest(provided, expected):
            self._drain_unread_body()
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"detail": "Missing or invalid X-OxHunter-Sandbox-Token header"},
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "Invalid Content-Length header"})
            return None
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"detail": "Request body exceeds 1MB limit"})
            return None
        if length == 0:
            return {}
        data = self.rfile.read(length)
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": f"Invalid JSON payload: {exc}"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "JSON payload must be an object"})
            return None
        return parsed

    def do_GET(self) -> None:  # noqa: N802
        if not self._authenticate():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            cfg = self.server.config
            tools = probe_tools(cfg.verumx8_root, cfg.oxspa_sidecar)
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "proxy": cfg.enforced_proxy_url,
                    "unrestricted_exec": cfg.unrestricted_exec,
                    "tools": tools,
                },
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"detail": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._authenticate():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/exec":
            self._handle_exec()
            return
        if parsed.path.startswith("/kill/"):
            engagement_id = unquote(parsed.path[len("/kill/") :]).strip()
            if not engagement_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "Missing engagement_id"})
                return
            killed_pids = self.server.registry.kill_engagement(engagement_id)
            self._send_json(
                HTTPStatus.OK,
                {
                    "engagement_id": engagement_id,
                    "killed_pids": killed_pids,
                },
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"detail": "Not found"})

    def _handle_exec(self) -> None:
        payload = self._read_json_body()
        if payload is None:
            return

        engagement_id = str(payload.get("engagement_id") or "").strip()
        if not engagement_id:
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "engagement_id is required"})
            return

        raw_slug = payload.get("engagement_slug")
        if raw_slug is None or str(raw_slug).strip() == "":
            raw_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", engagement_id).strip("-") or "default"
        try:
            safe_slug = sanitize_slug(str(raw_slug))
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": str(exc)})
            return

        argv = payload.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x != "" for x in argv):
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "argv must be a non-empty list of non-empty strings"})
            return

        raw_timeout = payload.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
        try:
            timeout_seconds = int(raw_timeout)
        except (TypeError, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "timeout_seconds must be an integer"})
            return
        if timeout_seconds < 1 or timeout_seconds > MAX_TIMEOUT_SECONDS:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"detail": f"timeout_seconds must be between 1 and {MAX_TIMEOUT_SECONDS}"},
            )
            return

        env_overrides = payload.get("env_overrides")
        if env_overrides is not None and not isinstance(env_overrides, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "env_overrides must be an object"})
            return

        cfg = self.server.config
        engagements_root = cfg.engagements_dir.resolve()
        work_dir = (engagements_root / safe_slug).resolve()
        try:
            work_dir.relative_to(engagements_root)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "engagement_slug escapes engagements directory"})
            return
        work_dir.mkdir(parents=True, exist_ok=True)

        if cfg.unrestricted_exec:
            exec_cmd = list(argv)
        else:
            exec_cmd = [
                sys.executable,
                str(cfg.tool_wrapper_path),
                "--timeout",
                str(timeout_seconds),
                "--",
                *argv,
            ]
        child_env = build_child_env(
            engagement_id,
            cfg.enforced_proxy_url,
            env_overrides,
            unrestricted_exec=cfg.unrestricted_exec,
        )

        popen_kwargs: dict[str, Any] = {
            "cwd": str(work_dir),
            "env": child_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True

        started = time.monotonic()
        try:
            proc = subprocess.Popen(exec_cmd, **popen_kwargs)
        except FileNotFoundError as exc:
            self._send_json(
                HTTPStatus.OK,
                {
                    "exit_code": 127,
                    "stdout": "",
                    "stderr": f"[OXHUNTER-SANDBOX-ERROR] Executable not found: {argv[0]} ({exc})",
                    "duration_ms": 0,
                    "blocked": False,
                    "command": argv,
                },
            )
            return
        self.server.registry.register(engagement_id, proc)
        timed_out = False
        stdout_bytes = b""
        stderr_bytes = b""
        try:
            # Give wrapper slightly more wall time than its internal timeout so it can emit clean timeout exit 124.
            stdout_bytes, stderr_bytes = proc.communicate(timeout=timeout_seconds + 5)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_process_tree(proc)
            try:
                stdout_bytes, stderr_bytes = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                stdout_bytes, stderr_bytes = b"", b""
        finally:
            self.server.registry.unregister(engagement_id, proc)

        duration_ms = int((time.monotonic() - started) * 1000)
        exit_code = TIMEOUT_EXIT_CODE if timed_out else (proc.returncode if proc.returncode is not None else -1)
        stdout_text = _truncate_text(stdout_bytes)
        stderr_text = _truncate_text(stderr_bytes)
        if timed_out and not stderr_text:
            stderr_text = f"[OXHUNTER-SANDBOX-TIMEOUT] Command exceeded {timeout_seconds}s timeout."

        blocked = exit_code == POLICY_BLOCK_EXIT_CODE or "[OXHUNTER-SANDBOX-BLOCK]" in stderr_text

        self._send_json(
            HTTPStatus.OK,
            {
                "exit_code": exit_code,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "duration_ms": duration_ms,
                "blocked": blocked,
                "command": argv,
            },
        )


def load_config_from_env() -> ExecutorConfig:
    here = Path(__file__).resolve().parent
    default_wrapper = Path("/opt/sandbox/tool_wrapper.py")
    if not default_wrapper.is_file():
        default_wrapper = here / "tool_wrapper.py"

    unrestricted_raw = os.environ.get("SANDBOX_UNRESTRICTED_EXEC", "false").strip().lower()
    return ExecutorConfig(
        token=os.environ.get("SANDBOX_EXEC_TOKEN", "").strip(),
        tool_wrapper_path=Path(os.environ.get("TOOL_WRAPPER_PATH", str(default_wrapper))),
        engagements_dir=Path(os.environ.get("ENGAGEMENTS_DIR", "/workspace/engagements")),
        verumx8_root=Path(os.environ.get("VERUMX8_ROOT", "/opt/verumx8")),
        oxspa_sidecar=Path(os.environ.get("OXSPA_SIDECAR", "/opt/oxburp/OxSpaSidecar.py")),
        enforced_proxy_url=ENFORCED_PROXY_URL,
        unrestricted_exec=unrestricted_raw in {"1", "true", "yes", "on"},
    )


def main() -> int:
    host = os.environ.get("SANDBOX_EXEC_HOST", DEFAULT_HOST)
    port = int(os.environ.get("SANDBOX_EXEC_PORT", str(DEFAULT_PORT)))
    config = load_config_from_env()
    if not config.token:
        sys.stderr.write("[OXHUNTER-SANDBOX-FATAL] SANDBOX_EXEC_TOKEN must be configured.\n")
        sys.stderr.flush()
        return 1

    server = SandboxExecutorServer((host, port), config)
    sys.stderr.write(
        f"[oxhunter-sandbox-exec] Listening on http://{host}:{port} "
        f"(proxy={config.enforced_proxy_url}, engagements={config.engagements_dir})\n"
    )
    sys.stderr.flush()

    def _handle_signal(signum: int, _frame: Any) -> None:
        sys.stderr.write(f"[oxhunter-sandbox-exec] Received signal {signum}, shutting down...\n")
        sys.stderr.flush()
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except (ValueError, OSError):
            pass

    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
