#!/usr/bin/env bash
# Thin Interactsh wrapper. Does not invent a tunnel if the binary is missing.
set -euo pipefail
CMD="${1:-help}"

help() {
  cat <<EOF
usage:
  $0 start
  $0 url
  $0 check TOKEN
  $0 stop
Need VERUMX8_OOB_DIR or VERUMX8_ENGAGEMENT (no shared /tmp default).
EOF
}

if [[ "$CMD" == "help" ]] || [[ "$CMD" == "-h" ]] || [[ "$CMD" == "--help" ]]; then
  help
  exit 0
fi

if [[ -n "${VERUMX8_ENGAGEMENT:-}" ]]; then
  ROOT="${VERUMX8_OOB_DIR:-$VERUMX8_ENGAGEMENT/oob}"
else
  ROOT="${VERUMX8_OOB_DIR:-}"
  if [[ -z "$ROOT" ]]; then
    echo "set VERUMX8_OOB_DIR or VERUMX8_ENGAGEMENT" >&2
    exit 2
  fi
fi

mkdir -p "$ROOT"
PIDFILE="$ROOT/client.pid"
META="$ROOT/client.meta"
OUT="$ROOT/events.jsonl"


start() {
  if ! command -v interactsh-client >/dev/null 2>&1; then
    echo "TOOL-ABSENT interactsh-client" >&2
    exit 2
  fi
  if [[ -f "$PIDFILE" ]]; then
    local old
    old="$(cut -d' ' -f1 "$PIDFILE" 2>/dev/null || true)"
    if [[ -n "$old" ]] && kill -0 "$old" 2>/dev/null; then
      if [[ -f "/proc/$old/comm" ]] && grep -q interactsh "/proc/$old/comm"; then
        echo "already-running pid=$old"
        return 0
      fi
    fi
  fi
  setsid interactsh-client -json -o "$OUT" >"$ROOT/client.log" 2>&1 &
  local pid=$!
  disown "$pid" 2>/dev/null || true
  echo "$pid" >"$PIDFILE"
  date -u +%s >"$META"
  sleep 2
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "FAILED listener-dead pid=$pid log=$ROOT/client.log" >&2
    rm -f "$PIDFILE"
    exit 3
  fi
  echo "READY pid=$pid log=$ROOT/client.log out=$OUT"
}

url() {
  if [[ -f "$ROOT/client.log" ]]; then
    local found
    found="$(grep -Eo '[a-zA-Z0-9.-]+\.(oast\.[a-z]+|interact\.sh)[a-zA-Z0-9.-]*' "$ROOT/client.log" | tail -n 1 || true)"
    if [[ -z "$found" ]]; then
      found="$(grep -Eo '([a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,}' "$ROOT/client.log" | grep -vE 'github\.com|projectdiscovery|interactsh' | tail -n 1 || true)"
    fi
    echo "$found"
  fi
}

check() {
  local token="${1:-}"
  if [[ -z "$token" ]]; then
    echo "need token" >&2
    exit 1
  fi
  if [[ ! -f "$OUT" ]]; then
    echo "NO-EVENTS"
    exit 3
  fi
  # exact token as its own field/word, not a substring of a longer id
  if grep -E "(^|[^A-Za-z0-9_-])${token}([^A-Za-z0-9_-]|$)" "$OUT" >/dev/null 2>&1; then
    echo "HIT"
    grep -E "(^|[^A-Za-z0-9_-])${token}([^A-Za-z0-9_-]|$)" "$OUT" | tail -n 5
  else
    echo "MISS"
    exit 4
  fi
}

stop() {
  if [[ -f "$PIDFILE" ]]; then
    local pid
    pid="$(head -n 1 "$PIDFILE")"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      if [[ -f "/proc/$pid/comm" ]] && ! grep -q interactsh "/proc/$pid/comm"; then
        echo "refused-stop foreign-pid=$pid" >&2
        rm -f "$PIDFILE" "$META"
        exit 5
      fi
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$PIDFILE" "$META"
  fi
  echo "stopped"
}

case "$CMD" in
  start) start ;;
  url) url ;;
  check) check "${2:-}" ;;
  stop) stop ;;
  *) help ;;
esac
