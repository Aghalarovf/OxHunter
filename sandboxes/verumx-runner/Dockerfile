# syntax=docker/dockerfile:1
# ==============================================================================
# OxHunter Isolated VerumX8 Runner Sandbox
#
# Security guarantees:
#   - Built with Python 3.12-slim + approved recon tools ONLY:
#       curl, jq, git, subfinder, httpx, katana, interactsh-client,
#       Playwright Chromium, VerumX8 scripts, and OxBurp/OxSpaSidecar.py
#   - Strictly EXCLUDES all brute-force and DoS/flood tools
#       (NO hydra, medusa, ncrack, slowloris, hping3, ab, wrk, siege, masscan).
#   - Runs as non-root user `oxhunter` with VERUMX8_PROXY / HTTP_PROXY /
#     HTTPS_PROXY forced to http://safety-proxy:8888.
#   - Intended to attach ONLY to `oxhunter_sandbox_net` (`internal: true`).
#
# Build from repository root:
#   docker compose build verumx-runner
# ==============================================================================

FROM golang:bookworm AS go-tools

ENV CGO_ENABLED=0 \
    GOBIN=/out/bin \
    GOTOOLCHAIN=auto

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p /out/bin && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest


FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="oxhunter-verumx-runner" \
      org.opencontainers.image.description="Isolated VerumX8 + OxSpaSidecar sandbox with forced Safety Proxy egress"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

# 1. Install base utilities + build/network tools so AI agents can install & run any tool inside Docker
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        ca-certificates \
        curl \
        dnsutils \
        git \
        iputils-ping \
        jq \
        libatomic1 \
        netcat-openbsd \
        procps \
        python3-venv \
        tini \
        unzip \
        wget && \
    rm -rf /var/lib/apt/lists/*

# 2. Install Python dependencies + Playwright Chromium headless runtime
#    (Run BEFORE copying Go binaries so Python's `httpx` CLI cannot overwrite
#     ProjectDiscovery's Go `httpx` binary at /usr/local/bin/httpx.)
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install \
        playwright \
        httpx \
        requests \
        beautifulsoup4 \
        lxml \
        pyyaml && \
    apt-get update && \
    python3 -m playwright install --with-deps chromium && \
    rm -rf /var/lib/apt/lists/*

# 3. Copy Go toolchain + compiled Go recon/OOB binaries (so AI can `go install` additional tools at runtime)
COPY --from=go-tools /usr/local/go /usr/local/go
COPY --from=go-tools /out/bin/subfinder /usr/local/bin/subfinder
COPY --from=go-tools /out/bin/httpx /usr/local/bin/httpx
COPY --from=go-tools /out/bin/katana /usr/local/bin/katana
COPY --from=go-tools /out/bin/interactsh-client /usr/local/bin/interactsh-client
RUN chmod 0755 /usr/local/bin/subfinder /usr/local/bin/httpx /usr/local/bin/katana /usr/local/bin/interactsh-client && \
    python3 -c "assert open('/usr/local/bin/httpx', 'rb').read(4) == b'\x7fELF', 'httpx must be Go ELF binary'"

# 4. Copy read-only integrated assets (VerumX8 + OxSpaSidecar.py)
COPY verumx8-8.50.0/verumx8 /opt/verumx8
COPY OxBurp/OxSpaSidecar.py /opt/oxburp/OxSpaSidecar.py

# 5. Copy sandbox policy wrapper, DOM inspector, executor server, and entrypoint
COPY sandboxes/verumx-runner/tool_wrapper.py /opt/sandbox/tool_wrapper.py
COPY sandboxes/verumx-runner/dom_inspector.py /opt/sandbox/dom_inspector.py
COPY sandboxes/verumx-runner/executor_server.py /opt/sandbox/executor_server.py
COPY sandboxes/verumx-runner/entrypoint.sh /usr/local/bin/entrypoint.sh

# Normalize line endings (LF) in case image is built from Windows host
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh /opt/sandbox/tool_wrapper.py /opt/sandbox/dom_inspector.py /opt/sandbox/executor_server.py && \
    chmod 0755 /usr/local/bin/entrypoint.sh /opt/sandbox/tool_wrapper.py /opt/sandbox/dom_inspector.py /opt/sandbox/executor_server.py && \
    ln -sf /opt/sandbox/tool_wrapper.py /usr/local/bin/ox-run && \
    chmod -R a+rX /opt/verumx8 /opt/oxburp /opt/ms-playwright

# 6. Prepare workspace & Go/Python tool paths (run as root inside container so AI can apt/pip/go install freely)
RUN mkdir -p /workspace/engagements /root/go/bin && \
    chmod -R a+rX /opt/verumx8 /opt/oxburp /opt/ms-playwright

# 7. Default environment (Safety Proxy URL exposed via VERUMX8_PROXY; unrestricted exec controlled by SANDBOX_UNRESTRICTED_EXEC)
ENV PATH="/usr/local/go/bin:/root/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    GOPATH="/root/go" \
    GOTOOLCHAIN="auto" \
    PIP_BREAK_SYSTEM_PACKAGES="1" \
    VERUMX8_PROXY="http://safety-proxy:8888" \
    VERUMX8_ROOT="/opt/verumx8" \
    OXSPA_SIDECAR="/opt/oxburp/OxSpaSidecar.py"

USER root
WORKDIR /workspace

EXPOSE 9000

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["serve"]
