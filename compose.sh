#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

gen_random_hex32() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets; print(secrets.token_hex(32))"
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

if [[ ! -f ".env" ]]; then
    if [[ ! -f ".env.example" ]]; then
        echo "[ERROR] .env.example not found; cannot create .env." >&2
        exit 1
    fi

    jwt_secret="$(gen_random_hex32)"
    vault_key="$(gen_random_hex32)"
    sandbox_token="$(gen_random_hex32)"
    set -o noclobber
    sed \
        -e "s|replace-with-strong-random-jwt-secret-at-least-32-chars|${jwt_secret}|g" \
        -e "s|replace-with-strong-32-byte-aes-gcm-master-key|${vault_key}|g" \
        -e "s|replace-with-random-sandbox-exec-token|${sandbox_token}|g" \
        .env.example > .env
    set +o noclobber
    chmod 600 .env
    echo "[INFO] Created .env from .env.example with fresh random secrets."
fi

if docker compose version >/dev/null 2>&1; then
    exec docker compose "$@"
elif command -v docker-compose >/dev/null 2>&1; then
    exec docker-compose "$@"
else
    echo "[ERROR] Docker Compose is required to run compose.sh." >&2
    exit 1
fi
