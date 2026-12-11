#!/usr/bin/env bash
# ==============================================================================
# OxHunter Zero-Data-Loss In-Place Updater (Linux / macOS / VPS)
#
# Pulls latest updates from https://github.com/Aghalarovf/OxHunter.git,
# rebuilds ONLY changed services, runs Alembic schema migrations, and warns
# if new variables were added to .env.example — without ever touching .env,
# engagements/, or PostgreSQL / Redis Docker volumes.
#
# Usage:
#   ./update.sh
#   ./update.sh --branch main
#   ./update.sh --all
#   ./update.sh --no-restart
#   ./update.sh --stash
# ==============================================================================
set -euo pipefail

# Always use BuildKit layer/mount caching so unchanged layers are never rebuilt.
export DOCKER_BUILDKIT=1
export COMPOSE_DOCKER_CLI_BUILD=1

REPO_URL="${OXHUNTER_REPO_URL:-https://github.com/Aghalarovf/OxHunter.git}"
BRANCH="main"
FORCE_ALL=0
NO_RESTART=0
AUTO_STASH=0

usage() {
    cat <<'EOF'
Usage: ./update.sh [options]

Options:
  --branch <name>   Git branch to track and pull (default: main)
  --all             Force rebuild and restart of all core services
  --no-restart      Pull Git updates only; skip Docker builds and migrations
  --stash           Automatically stash tracked local modifications before pull
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --branch)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] --branch requires a branch name." >&2
                exit 2
            fi
            BRANCH="$2"
            shift 2
            ;;
        --branch=*)
            BRANCH="${1#*=}"
            shift
            ;;
        --all)
            FORCE_ALL=1
            shift
            ;;
        --no-restart)
            NO_RESTART=1
            shift
            ;;
        --stash)
            AUTO_STASH=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v git >/dev/null 2>&1; then
    echo "[ERROR] git is required to run update.sh." >&2
    exit 1
fi

# Detect Docker Compose CLI
COMPOSE_CMD=()
if [[ "$NO_RESTART" -eq 0 ]]; then
    if docker compose version >/dev/null 2>&1; then
        COMPOSE_CMD=(docker compose)
    elif command -v docker-compose >/dev/null 2>&1; then
        COMPOSE_CMD=(docker-compose)
    else
        echo "[WARN] Docker Compose not found; continuing with Git update only."
        NO_RESTART=1
    fi
fi

echo "=================================================================="
echo " OxHunter In-Place Updater (branch: ${BRANCH})"
echo "=================================================================="

FIRST_GIT_SYNC=0
STASH_CREATED=0
OLD_HEAD=""
NEW_HEAD=""

if [[ ! -d ".git" ]]; then
    echo "[INFO] No .git directory found (e.g. ZIP install). Bootstrapping Git safely..."
    echo "[INFO] Untracked local files (.env, engagements/) will NOT be overwritten."
    git init -b "$BRANCH" >/dev/null 2>&1 || git init >/dev/null
    git remote add origin "$REPO_URL"
    git fetch origin "$BRANCH"
    git checkout -B "$BRANCH" "origin/$BRANCH" --no-track 2>/dev/null || {
        # If local tracked files already exist from a ZIP extract, align index & working tree
        # to origin/$BRANCH WITHOUT touching untracked files (.env, engagements/).
        git reset --mixed "origin/$BRANCH"
        git checkout -f "origin/$BRANCH" -- .
        git branch -M "$BRANCH"
    }
    git branch --set-upstream-to="origin/$BRANCH" "$BRANCH" >/dev/null 2>&1 || true
    NEW_HEAD="$(git rev-parse HEAD)"
    FIRST_GIT_SYNC=1
    echo "[OK] Synced working tree to origin/${BRANCH} (${NEW_HEAD:0:8})."
else
    if ! git remote get-url origin >/dev/null 2>&1; then
        echo "[INFO] Adding missing origin remote: ${REPO_URL}"
        git remote add origin "$REPO_URL"
    fi

    # Check tracked working tree modifications (never touch untracked .env or engagements/)
    if ! git diff --quiet || ! git diff --cached --quiet; then
        if [[ "$AUTO_STASH" -eq 1 ]]; then
            STASH_MSG="oxhunter-update-$(date +%Y%m%d_%H%M%S)"
            echo "[INFO] Stashing local tracked changes (${STASH_MSG})..."
            git stash push -m "$STASH_MSG"
            STASH_CREATED=1
        else
            echo "[ERROR] Local tracked files have uncommitted changes." >&2
            echo "        Commit your changes or re-run with: ./update.sh --stash" >&2
            exit 1
        fi
    fi

    OLD_HEAD="$(git rev-parse HEAD)"
    echo "[INFO] Fetching origin/${BRANCH}..."
    git fetch origin "$BRANCH"

    CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "")"
    if [[ "$CURRENT_BRANCH" != "$BRANCH" ]]; then
        echo "[INFO] Switching branch ${CURRENT_BRANCH:-detached} -> ${BRANCH}..."
        git checkout "$BRANCH" 2>/dev/null || git checkout -b "$BRANCH" "origin/$BRANCH"
    fi

    echo "[INFO] Pulling fast-forward updates..."
    git pull --ff-only origin "$BRANCH"
    NEW_HEAD="$(git rev-parse HEAD)"

    if [[ "$OLD_HEAD" == "$NEW_HEAD" ]]; then
        echo "[OK] Already up to date at ${NEW_HEAD:0:8}."
    else
        echo "[OK] Updated ${OLD_HEAD:0:8} -> ${NEW_HEAD:0:8}."
    fi
fi

# ------------------------------------------------------------------------------
# Auto-create .env from .env.example on first run (never overwrites existing .env)
# ------------------------------------------------------------------------------
gen_random_hex32() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets; print(secrets.token_hex(32))"
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

ensure_env_file() {
    if [[ ! -f ".env" && -f ".env.example" ]]; then
        local jwt_secret vault_key sandbox_token
        jwt_secret="$(gen_random_hex32)"
        vault_key="$(gen_random_hex32)"
        sandbox_token="$(gen_random_hex32)"
        sed \
            -e "s|replace-with-strong-random-jwt-secret-at-least-32-chars|${jwt_secret}|g" \
            -e "s|replace-with-strong-32-byte-aes-gcm-master-key|${vault_key}|g" \
            -e "s|replace-with-random-sandbox-exec-token|${sandbox_token}|g" \
            .env.example > .env
        chmod 600 .env
        echo "[INFO] Created .env from .env.example with fresh random secrets. Edit .env to customize HOST_IP, ports, or DEV_ADMIN_PASSWORD."
    fi
}

ensure_env_file

# ------------------------------------------------------------------------------
# Compare .env.example vs .env for newly introduced configuration keys
# ------------------------------------------------------------------------------
check_env_diff() {
    if [[ ! -f ".env.example" || ! -f ".env" ]]; then
        return 0
    fi

    local missing_keys=()
    local line key
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        if [[ "$line" == *=* ]]; then
            key="${line%%=*}"
            key="${key//[[:space:]]/}"
            [[ -z "$key" ]] && continue
            if ! grep -Eq "^[[:space:]]*${key}[[:space:]]*=" .env; then
                missing_keys+=("$key")
            fi
        fi
    done < .env.example

    if [[ ${#missing_keys[@]} -gt 0 ]]; then
        echo ""
        echo "[WARN] New environment variable(s) found in .env.example that are missing from .env:"
        for key in "${missing_keys[@]}"; do
            echo "       - ${key}"
        done
        echo "       Review .env.example and add any needed values to .env."
        echo ""
    fi
}

check_env_diff

# ------------------------------------------------------------------------------
# Selective service rebuild & zero-data-loss DB migration
# ------------------------------------------------------------------------------
UP_TO_DATE=0
if [[ "$NO_RESTART" -eq 1 ]]; then
    echo "[INFO] --no-restart set; skipping Docker Compose rebuild and migrations."
else
    CH_PROXY=0
    CH_RUNNER=0
    CH_API=0
    CH_WEB=0
    RECREATE_ONLY=0

    if [[ "$FORCE_ALL" -eq 1 || "$FIRST_GIT_SYNC" -eq 1 ]]; then
        CH_PROXY=1; CH_RUNNER=1; CH_API=1; CH_WEB=1
    elif [[ -n "$OLD_HEAD" && "$OLD_HEAD" != "$NEW_HEAD" ]]; then
        CHANGED_FILES="$(git diff --name-only "$OLD_HEAD" "$NEW_HEAD")"
        while IFS= read -r changed; do
            [[ -z "$changed" ]] && continue
            case "$changed" in
                apps/api/*)
                    CH_API=1
                    ;;
                apps/web/*)
                    CH_WEB=1
                    ;;
                services/safety-proxy/*)
                    CH_PROXY=1
                    ;;
                sandboxes/verumx-runner/*|verumx8-8.50.0/*|OxBurp/OxSpaSidecar.py)
                    CH_RUNNER=1
                    ;;
                docker-compose.yml)
                    # Config-only change: recreate containers WITHOUT rebuilding images.
                    RECREATE_ONLY=1
                    ;;
            esac
        done <<< "$CHANGED_FILES"
    fi

    # Single de-duplicated build list (verumx-runner before api/web; each image built once).
    SERVICES_TO_UPDATE=()
    [[ "$CH_PROXY" -eq 1 ]] && SERVICES_TO_UPDATE+=("safety-proxy")
    [[ "$CH_RUNNER" -eq 1 ]] && SERVICES_TO_UPDATE+=("verumx-runner")
    [[ "$CH_API" -eq 1 ]] && SERVICES_TO_UPDATE+=("api")
    [[ "$CH_WEB" -eq 1 ]] && SERVICES_TO_UPDATE+=("web")

    if [[ ${#SERVICES_TO_UPDATE[@]} -gt 0 ]]; then
        echo "[INFO] Rebuilding & updating changed service(s): ${SERVICES_TO_UPDATE[*]}"
        echo "[INFO] Preserving Docker volumes (oxhunter_pgdata, oxhunter_redisdata), .env, and engagements/."
        "${COMPOSE_CMD[@]}" up -d --build "${SERVICES_TO_UPDATE[@]}"
    fi

    if [[ "$RECREATE_ONLY" -eq 1 ]]; then
        echo "[INFO] docker-compose.yml changed; applying configuration (no image rebuild)..."
        "${COMPOSE_CMD[@]}" up -d
    fi

    if [[ ${#SERVICES_TO_UPDATE[@]} -eq 0 && "$RECREATE_ONLY" -eq 0 ]]; then
        RUNNING_SERVICES="$("${COMPOSE_CMD[@]}" ps --status running --services 2>/dev/null || true)"
        MISSING_SERVICES=()
        for core_svc in postgres redis safety-proxy verumx-runner api web; do
            if ! grep -qx "$core_svc" <<< "$RUNNING_SERVICES"; then
                MISSING_SERVICES+=("$core_svc")
            fi
        done
        if [[ ${#MISSING_SERVICES[@]} -gt 0 ]]; then
            echo "[INFO] Service(s) not running: ${MISSING_SERVICES[*]}. Starting them (builds only missing images)..."
            "${COMPOSE_CMD[@]}" up -d
        else
            UP_TO_DATE=1
            echo "All services are already up to date and running."
        fi
    fi

    # Run Alembic migrations safely if api container is running (skipped when nothing changed)
    if [[ "$UP_TO_DATE" -eq 0 ]]; then
        if "${COMPOSE_CMD[@]}" ps --status running --services 2>/dev/null | grep -qx "api"; then
            echo "[INFO] Running database migrations (alembic upgrade head)..."
            "${COMPOSE_CMD[@]}" exec -T api alembic upgrade head
            echo "[OK] Database schema is up to date."
        else
            echo "[INFO] api service is not currently running; skipping alembic upgrade head."
        fi
    fi
fi

if [[ "$STASH_CREATED" -eq 1 ]]; then
    echo "[INFO] Restoring stashed local tracked changes (git stash pop)..."
    if ! git stash pop; then
        echo "[WARN] git stash pop reported conflicts; resolve them manually (stash preserved)." >&2
    fi
fi

echo "[DONE] OxHunter update complete."
