#!/usr/bin/env bash
# ==============================================================================
# OxHunter Isolated Sandbox Entrypoint
# Forces all egress through safety-proxy:8888, verifies absence of forbidden
# brute-force/DoS tools, and routes all tool commands via tool_wrapper.py.
# ==============================================================================
set -euo pipefail

ENFORCED_PROXY="http://safety-proxy:8888"
export VERUMX8_PROXY="${VERUMX8_PROXY:-${ENFORCED_PROXY}}"
UNRESTRICTED="${SANDBOX_UNRESTRICTED_EXEC:-false}"

if [[ "${UNRESTRICTED,,}" != "true" ]] && [[ "${UNRESTRICTED}" != "1" ]]; then
    # Strict mode: force all HTTP/HTTPS proxy environment variables to Safety Proxy.
    export HTTP_PROXY="${ENFORCED_PROXY}"
    export HTTPS_PROXY="${ENFORCED_PROXY}"
    export http_proxy="${ENFORCED_PROXY}"
    export https_proxy="${ENFORCED_PROXY}"
    export ALL_PROXY="${ENFORCED_PROXY}"
    export NO_PROXY=""
    export no_proxy=""

    # Sanity check: fail fast if any forbidden brute-force / DoS tool is present.
    FORBIDDEN_BINS=(hydra medusa ncrack patator slowloris hping3 hping ab wrk siege masscan zmap)
    for bin in "${FORBIDDEN_BINS[@]}"; do
        if command -v "${bin}" >/dev/null 2>&1; then
            echo "[OXHUNTER-SANDBOX-FATAL] Forbidden tool detected in image: ${bin}" >&2
            exit 126
        fi
    done
else
    # Unrestricted Docker mode: allow AI agents to install any tool (apt/pip/go/git) and run any process inside container.
    unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY || true
fi

if [[ $# -eq 0 ]] || [[ "${1}" == "serve" ]]; then
    echo "[oxhunter-sandbox] Starting executor server (unrestricted=${UNRESTRICTED}, proxy=${VERUMX8_PROXY}, user=$(id -un))..."
    exec python3 /opt/sandbox/executor_server.py
fi

if [[ "${1}" == "idle" ]]; then
    echo "[oxhunter-sandbox] Ready (proxy=${VERUMX8_PROXY}, user=$(id -un)). Waiting for orchestrator exec..."
    exec tail -f /dev/null
fi

if [[ "${1}" == "check-tools" ]]; then
    exec bash "${VERUMX8_ROOT:-/opt/verumx8}/scripts/check-tools.sh"
fi

# Support direct `ox-run ...` invocations without double-wrapping tool_wrapper.py.
if [[ "${1}" == "ox-run" ]] || [[ "${1}" == "/usr/local/bin/ox-run" ]]; then
    shift
    exec python3 /opt/sandbox/tool_wrapper.py "$@"
fi

if [[ "${UNRESTRICTED,,}" == "true" ]] || [[ "${UNRESTRICTED}" == "1" ]]; then
    exec "$@"
fi

# Route every command through the hardened argument sanitizer & timeout wrapper.
exec python3 /opt/sandbox/tool_wrapper.py -- "$@"
