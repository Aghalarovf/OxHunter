# OxHunter — Autonomous Web & API Bug Bounty Platform

**OxHunter** is a hardened, multi-tenant, SaaS-ready autonomous web & API security testing platform combining the native **VerumX8 (`verumx8-8.50.0`)** Two-Step Hunt Kernel, **OxBurp (`OxBurp.py`, `OxCrawler.py`, `OxSpaSidecar.py`)**, a Hybrid Multi-LLM Router with per-stage manual objectives, and a mandatory **Safety Proxy & Isolated Sandbox** architecture.

> **Authorization Notice:** OxHunter is designed exclusively for authorized security testing, bug bounty programs with explicit written scope, and local OWASP testing labs. All runtime traffic is enforced through scope, Identity Firewall, and Anti-DoS guardrails.

---

## Architecture Overview

```text
Operator / Dashboard (Next.js :3000) <──REST/WS──> Control Plane & Orchestrator (FastAPI :8000 / :8998)
                                                        │                │
                                             PostgreSQL + pgvector     Redis
                                                    (:5432)           (:6379)
                                                        │
                     ┌────────────── oxhunter_sandbox_net (internal: true) ──────────────┐
                     │  verumx-runner Sandbox (Python 3.12 + Go recon + Playwright)      │
                     │  ZERO direct internet access — forced VERUMX8_PROXY egress        │
                     └──────────────────────────────────┬────────────────────────────────┘
                                                        ▼
                                     Safety Proxy (:8888 proxy / :8889 control API)
                                     Scope · Identity Firewall · Anti-DoS · Kill-Switch
                                           │                                   │
                           [Local Live Burp Mode]                   [SaaS / Headless Mode]
                                           ▼                                   ▼
                      Burp Suite (:8080) + OxBurp.py / OxCrawler      Authorized Target
```

### Repository Structure

| Path | Role |
| :--- | :--- |
| `verumx8-8.50.0/` | Read-only integrated VerumX8 native hunt kernel, scripts, and Dual-Actor browser extension. |
| `OxBurp/` | Read-only integrated Burp Suite extensions (`OxBurp.py`, `OxCrawler.py`) and headless Playwright sidecar (`OxSpaSidecar.py`). |
| `apps/api/` | FastAPI Control Plane, Multi-Tenant DB, JWT Auth, AES-GCM Vault, Hybrid LLM Router, Two-Step Orchestrator, and Multi-Format Exporter. |
| `apps/web/` | Next.js Obsidian Tactical Command Center UI (`en.json` i18n pack, Attack Surface Graph, Live Mission Control). |
| `services/safety-proxy/` | Mandatory HTTP/HTTPS Egress Proxy (Scope Engine, Identity Firewall, Anti-DoS Rate Limiter, Circuit Breaker, Kill-Switch). |
| `sandboxes/verumx-runner/` | Hardened isolated sandbox image (`Dockerfile`, `entrypoint.sh`, `tool_wrapper.py`). |
| `labs/docker-compose.labs.yml` | Dedicated local OWASP Juice Shop (`:3001`) + OWASP crAPI (`:8880`) validation lab. |
| `docker-compose.yml` | Full-stack orchestration with isolated `oxhunter_sandbox_net` (`internal: true`). |

---

## Security & Guardrail Architecture

1. **Zero-Direct-Internet Sandbox (`oxhunter_sandbox_net` with `internal: true`):**
   - `verumx-runner` attaches **only** to `oxhunter_sandbox_net`. Docker omits any external gateway, making direct internet bypass impossible.
   - All HTTP/HTTPS egress is forced through `http://safety-proxy:8888` via `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `VERUMX8_PROXY`.
2. **Hardened Sandbox Image & `tool_wrapper.py` (`ox-run`):**
   - Includes only approved recon & browser tools (`curl`, `jq`, `git`, `subfinder`, `httpx`, `katana`, `interactsh-client`, Playwright Chromium, VerumX8 scripts, `OxSpaSidecar.py`).
   - Strictly **excludes** brute-force and DoS tools (no `hydra`, `medusa`, `ncrack`, `slowloris`, `hping3`, `wrk`, `ab`, `masscan`, `zmap`).
   - `tool_wrapper.py` blocks forbidden binaries, flood/aggressive flags, proxy-bypass flags (`--no-proxy`), excessive concurrency/rate flags (`>10` threads or `>10` RPS), cloud metadata SSRF destinations, and collection-level `DELETE` calls, and enforces hard execution timeouts.
3. **Safety Proxy Guardrails (`services/safety-proxy`):**
   - **Identity Firewall (Anti-Brute-Force):** On auth/login/OTP/reset endpoints, any identity outside `authorized_test_accounts` receives an immediate `403` block; authorized test accounts are still capped (default `8 req/min`) to prevent lockouts.
   - **Anti-DoS & Circuit Breaker:** Global + per-host token-bucket RPS caps, max concurrency/body size limits, and automatic cooldown on repeated `429/502/503/504` or `>3x` latency spikes.
   - **Emergency Kill-Switch:** Instantly revokes engagement egress on `POST http://safety-proxy:8889/kill/{engagement_id}` and terminates active workers.

---

## Quickstart

### 1. Configure Environment

First startup automatically creates `.env` from `.env.example` with fresh random secrets. Start the stack using the launcher for your platform:

```bash
# Linux / macOS / VPS
bash ./compose.sh up -d --build

# Windows PowerShell
.\compose.ps1 up -d --build
```

The launcher does not overwrite an existing `.env`. Edit it to customize `HOST_IP`, ports, `DEV_ADMIN_PASSWORD`, or `POSTGRES_PASSWORD`. LLM API keys (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, or local `OLLAMA_BASE_URL`) can be configured either in `.env` or encrypted at rest via the **Settings -> Vault** dashboard. The standard `docker compose` command does not create `.env`; use the launcher whenever the file may be missing.

#### Flexible Network Binding, Ports & Admin Password Sync (`.env`)

OxHunter supports safe, in-place configuration changes via `.env` without wiping the database:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `HOST_IP` | `0.0.0.0` | Host bind IP for public-facing `web` (`:3000`) and `api` (`:8000`) ports (`127.0.0.1` for local-only). |
| `INTERNAL_BIND_HOST` | `127.0.0.1` | Safe localhost bind IP for `postgres`, `redis`, `safety-proxy` (`:8888`/`:8889`), and VerumX8 `/sync` (`:8998`). |
| `PUBLIC_HOST` | `localhost` | Public IP or domain used by browsers (automatically populates `CORS_ORIGINS`, `NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_WS_URL`). |
| `WEB_PORT` / `API_PORT` | `3000` / `8000` | Exposed host ports for the Dashboard and Control Plane API. |
| `DEV_ADMIN_EMAIL` / `DEV_ADMIN_PASSWORD` | `operator@oxhunter.local` | Bootstrap admin credentials. |
| `ADMIN_SYNC_ON_STARTUP` | `true` | When `true`, changing `DEV_ADMIN_PASSWORD` in `.env` and restarting `api` (`docker compose up -d api`) immediately updates the existing admin password hash without resetting PostgreSQL. |

After changing `.env` network/port/password settings, apply in place:

```bash
docker compose up -d
```

### 2. Zero-Data-Loss In-Place Updates (`./update.sh` / `.\update.ps1`)

Pull future releases from GitHub (`https://github.com/Aghalarovf/OxHunter.git`) **without** wiping `.env`, `engagements/`, or PostgreSQL/Redis Docker volumes:

```bash
# Linux / macOS / VPS (chmod +x update.sh once if needed)
./update.sh

# Windows PowerShell
.\update.ps1
```

Supported flags:

- `--branch <name>` / `-Branch <name>` — Track and pull a specific branch (default: `main`).
- `--all` / `-All` — Force rebuild and restart of all services (`safety-proxy`, `api`, `web`, and `verumx-runner`).
- `--no-restart` / `-NoRestart` — Pull Git changes only; skip Docker builds and migrations.
- `--stash` / `-Stash` — Automatically stash tracked local modifications before pulling and pop afterward.

What the updater does automatically:
1. Bootstraps `.git` cleanly if the installation was unpacked from `OxHunter.zip` (never overwriting `.env` or `engagements/`).
2. Runs `git fetch` + `git pull --ff-only` and diffs changed files to rebuild **only** affected services (`apps/api`, `apps/web`, `services/safety-proxy`, `sandboxes/verumx-runner`, `docker-compose.yml`).
3. Runs `docker compose exec -T api alembic upgrade head` when `api` is running to apply schema migrations in place.
4. Compares `.env.example` against `.env` and warns if any new environment keys were introduced.

### 3. Choose Operating Mode

#### Mode A: Local Live Burp Mode (Interactive Local Workstation)

Route all validated agent traffic through your local Burp Suite Proxy listener so every request appears live in Burp HTTP History and flows into `OxBurp.py`:

1. Start Burp Suite locally with a proxy listener on `0.0.0.0:8080` (or loopback forwarded to Docker host).
2. In `.env`, set:
   ```dotenv
   BURP_UPSTREAM_URL=http://host.docker.internal:8080
   OXBURP_EXPORT_DIR=./engagements/_oxburp_live
   ```
3. *(Optional)* Enable Burp Professional's **MCP Server** extension (`127.0.0.1:9876`) so agents can read proxy history and replay via Repeater.
4. Launch the stack:
   ```bash
   docker compose up -d --build
   ```

#### Mode B: SaaS / Headless Mode (VPS / Cloud / No Burp)

Run completely headless without Burp Suite. Safety Proxy forwards authorized traffic directly to targets, records full HTTP telemetry into PostgreSQL, and runs `OxSpaSidecar.py` inside the sandbox with headless Playwright Chromium:

1. Ensure `BURP_UPSTREAM_URL` is left empty in `.env`:
   ```dotenv
   BURP_UPSTREAM_URL=
   ```
2. Launch the stack:
   ```bash
   docker compose up -d --build
   ```

Access the dashboard at **`http://localhost:3000`** (API docs at **`http://localhost:8000/docs`**).

---

## OxBurp.py, OxCrawler.py & OxSpaSidecar.py Integration

- **`OxBurp.py` (Burp Suite Extension):** Load `OxBurp/OxBurp.py` in Burp Suite (`Extensions -> Add -> Python / Jython`). Point its JSONL & `JS-Files/javascript_files.json` export path to `OXBURP_EXPORT_DIR` (default `./engagements/_oxburp_live`), or push live batches to `POST http://localhost:8000/api/v1/engagements/{id}/ingest/oxburp`. OxHunter watches the live stream and feeds VerumX8's surface harvest pipeline.
- **`OxCrawler.py` (Burp Suite Extension):** Load `OxBurp/OxCrawler.py` alongside `OxBurp.py` for interactive deep crawling in Local Live Burp Mode.
- **`OxSpaSidecar.py` (Playwright Headless SPA Sidecar):** Baked directly into the `verumx-runner` sandbox at `/opt/oxburp/OxSpaSidecar.py`. Executed via `ox-run` with forced `--proxy http://safety-proxy:8888`, enabling SPA route/XHR/GraphQL discovery in both Local Live Burp Mode and Headless SaaS Mode.

---

## VerumX8 Dual-Actor Extension Sync (Alice / Bob)

For targets behind MFA, SSO, or CAPTCHA, use the integrated VerumX8 Dual-Actor browser extension to stream fresh cookies, Bearer JWTs, and anti-CSRF tokens directly into OxHunter:

1. Open Chrome / Brave / Edge -> `chrome://extensions/` -> enable **Developer mode**.
2. Click **Load unpacked** and select `verumx8-8.50.0/verumx8/assets/extension/` (or install `verum-sync.user.js` in Tampermonkey/Violentmonkey for Firefox/Safari).
3. Open two separate browser windows/profiles: assign Window 1 as **Actor A (Alice)** and Window 2 as **Actor B (Bob)**.
4. OxHunter maps host port **`8998 -> api:8000`** by default, so the extension's built-in endpoint **`http://127.0.0.1:8998/sync`** (as well as **`http://localhost:8000/api/v1/sessions/sync`**) works immediately with zero extension edits.

---

## Local OWASP Testing Labs (Juice Shop & crAPI)

Validate OxHunter end-to-end safely against local intentionally vulnerable targets before running against real bug bounty programs:

1. Start the dedicated lab stack:
   ```bash
   docker compose -f labs/docker-compose.labs.yml up -d
   ```
   - **OWASP Juice Shop:** `http://localhost:3001`
   - **OWASP crAPI:** `http://localhost:8880`
   - **crAPI MailHog Inbox:** `http://localhost:8025`
2. Enable local lab targeting in `.env`:
   ```dotenv
   ALLOW_LOCAL_LAB=true
   ```
   Restart `safety-proxy` (`docker compose up -d safety-proxy`), create an engagement with `allow_local_lab: true` and your authorized lab test accounts (e.g., `alice@example.com`, `bob@example.com`), and launch a Two-Step hunt.
3. Tear down labs when done:
   ```bash
   docker compose -f labs/docker-compose.labs.yml down -v
   ```

---

## Hardened Sandbox Executor (`verumx-runner`)

`verumx-runner` starts automatically with `docker compose up -d` and runs a lightweight internal executor HTTP server (`executor_server.py`) on `verumx-runner:9000` over `oxhunter_sandbox_net` (`internal: true`, zero host ports exposed, zero `docker.sock` required, authenticated via `X-OxHunter-Sandbox-Token`).

Every tool invocation from the Control Plane (`POST http://verumx-runner:9000/exec`) is routed strictly through `tool_wrapper.py` with forced `VERUMX8_PROXY=http://safety-proxy:8888`, and emergency kill-switch calls (`POST /kill/{engagement_id}`) send `SIGKILL` directly to active subprocess groups for that engagement.

Verify tools and forced proxy egress directly inside the isolated container:

```bash
docker compose run --rm verumx-runner check-tools
docker compose run --rm verumx-runner ox-run --dry-run -- subfinder -d example.com
```

---

## Service Ports Reference

| Service | Host Port | Purpose |
| :--- | :--- | :--- |
| `web` | `3000` | OxHunter Next.js Dashboard |
| `api` | `8000` | FastAPI Control Plane REST API & WebSockets (`/api/v1/*`, `/ws/*`) |
| `api` (sync) | `8998` | VerumX8 Dual-Actor Extension compatibility listener (`/sync`) |
| `safety-proxy` | `8888` | Mandatory HTTP/HTTPS Egress Proxy |
| `safety-proxy` | `8889` | Safety Proxy Control & Telemetry API (`/health`, `/policy/{id}`, `/kill/{id}`, `/stats/{id}`) |
| `postgres` | `5432` | PostgreSQL 16 + `pgvector` |
| `redis` | `6379` | Redis 7 (Rate Limits, Event Bus, Queues) |
| `juice-shop` (lab) | `3001` | Local OWASP Juice Shop lab target |
| `crapi-web` (lab) | `8880` | Local OWASP crAPI lab target |
| `crapi-mailhog` (lab) | `8025` | Local crAPI MailHog inbox UI |
