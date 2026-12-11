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
# Compare .env.example vs .env for newly introduced configuration keys
# ------------------------------------------------------------------------------
check_env_diff() {
    if [[ ! -f ".env.example" ]]; then
        return 0
    fi
    if [[ ! -f ".env" ]]; then
        echo "[WARN] .env file does not exist yet. Create one with: cp .env.example .env"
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
if [[ "$NO_RESTART" -eq 1 ]]; then
    echo "[INFO] --no-restart set; skipping Docker Compose rebuild and migrations."
else
    SERVICES_TO_UPDATE=()
    REBUILD_SANDBOX=0

    add_service() {
        local svc="$1"
        local existing
        for existing in "${SERVICES_TO_UPDATE[@]:-}"; do
            [[ "$existing" == "$svc" ]] && return 0
        done
        SERVICES_TO_UPDATE+=("$svc")
    }

    if [[ "$FORCE_ALL" -eq 1 || "$FIRST_GIT_SYNC" -eq 1 ]]; then
        add_service "safety-proxy"
        add_service "api"
        add_service "web"
        REBUILD_SANDBOX=1
    elif [[ -n "$OLD_HEAD" && "$OLD_HEAD" != "$NEW_HEAD" ]]; then
        CHANGED_FILES="$(git diff --name-only "$OLD_HEAD" "$NEW_HEAD")"
        while IFS= read -r changed; do
            [[ -z "$changed" ]] && continue
            case "$changed" in
                apps/api/*)
                    add_service "api"
                    ;;
                apps/web/*)
                    add_service "web"
                    ;;
                services/safety-proxy/*)
                    add_service "safety-proxy"
                    ;;
                sandboxes/verumx-runner/*|verumx8-8.50.0/*|OxBurp/OxSpaSidecar.py)
                    REBUILD_SANDBOX=1
                    ;;
                docker-compose.yml)
                    add_service "safety-proxy"
                    add_service "api"
                    add_service "web"
                    REBUILD_SANDBOX=1
                    ;;
            esac
        done <<< "$CHANGED_FILES"
    fi

    if [[ ${#SERVICES_TO_UPDATE[@]} -gt 0 ]]; then
        echo "[INFO] Rebuilding & updating changed service(s): ${SERVICES_TO_UPDATE[*]}"
        echo "[INFO] Preserving Docker volumes (oxhunter_pgdata, oxhunter_redisdata), .env, and engagements/."
        "${COMPOSE_CMD[@]}" up -d --build "${SERVICES_TO_UPDATE[@]}"
    else
        echo "[INFO] No container service code changed; skipping rebuild."
    fi

    if [[ "$REBUILD_SANDBOX" -eq 1 ]]; then
        echo "[INFO] Rebuilding & restarting isolated sandbox executor (verumx-runner)..."
        "${COMPOSE_CMD[@]}" up -d --build verumx-runner
    fi

    # Run Alembic migrations safely if api container is running
    if "${COMPOSE_CMD[@]}" ps --status running --services 2>/dev/null | grep -qx "api"; then
        echo "[INFO] Running database migrations (alembic upgrade head)..."
        "${COMPOSE_CMD[@]}" exec -T api alembic upgrade head
        echo "[OK] Database schema is up to date."
    else
        echo "[INFO] api service is not currently running; skipping alembic upgrade head."
    fi
fi

if [[ "$STASH_CREATED" -eq 1 ]]; then
    echo "[INFO] Restoring stashed local tracked changes (git stash pop)..."
    if ! git stash pop; then
        echo "[WARN] git stash pop reported conflicts; resolve them manually (stash preserved)." >&2
    fi
fi

echo "[DONE] OxHunter update complete."
