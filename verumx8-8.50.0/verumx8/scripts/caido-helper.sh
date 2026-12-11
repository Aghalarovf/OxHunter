#!/usr/bin/env bash
# Caido proxy daemon manager for VerumX8.
set -euo pipefail

CMD="${1:-help}"
DATA_DIR="${VERUMX8_CAIDO_DIR:-$HOME/.local/share/caido}"
PIDFILE="$DATA_DIR/caido.pid"
LOGFILE="$DATA_DIR/caido.log"
PORT="${CAIDO_PORT:-8080}"
ADDR="127.0.0.1:${PORT}"

mkdir -p "$DATA_DIR"

help() {
  cat <<EOF
usage:
  $0 start    - Start Caido daemon on $ADDR (headless)
  $0 stop     - Stop Caido daemon
  $0 status   - Check if Caido is running
  $0 url      - Output Caido Web UI URL
EOF
}

is_running() {
  if [[ -f "$PIDFILE" ]]; then
    local pid
    pid="$(head -n 1 "$PIDFILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      if [[ -f "/proc/$pid/comm" ]] && grep -qiE "caido|caido-cli" "/proc/$pid/comm"; then
        return 0
      fi
      if [[ -f "/proc/$pid/cmdline" ]] && grep -qiE "caido|caido-cli" "/proc/$pid/cmdline"; then
        return 0
      fi
    fi
  fi
  # Check if a caido process is running and port is active
  local caido_pids
  caido_pids="$(pgrep -f "(caido-cli|caido)" 2>/dev/null || true)"
  if [[ -n "$caido_pids" ]]; then
    if (echo >"/dev/tcp/127.0.0.1/$PORT") >/dev/null 2>&1; then
      return 0
    fi
  fi
  return 1
}

start() {
  if ! command -v caido-cli >/dev/null 2>&1 && ! command -v caido >/dev/null 2>&1; then
    echo "TOOL-ABSENT caido-cli" >&2
    exit 2
  fi

  if is_running; then
    echo "ALREADY-RUNNING address=$ADDR ui=http://$ADDR"
    return 0
  fi

  # Check if port is already occupied by a non-Caido service
  if (echo >"/dev/tcp/127.0.0.1/$PORT") >/dev/null 2>&1; then
    echo "[-] ERROR: Port $PORT is already in use by another service." >&2
    echo "[*] Please specify a different port: CAIDO_PORT=8082 $0 start" >&2
    exit 4
  fi

  local bin="caido-cli"
  if ! command -v caido-cli >/dev/null 2>&1; then
    bin="caido"
  fi

  setsid "$bin" --listen "$ADDR" --no-open --no-sync >"$LOGFILE" 2>&1 &
  local pid=$!
  disown "$pid" 2>/dev/null || true
  echo "$pid" >"$PIDFILE"

  # Wait for port to become available (up to 5s)
  local ready=0
  for _ in {1..25}; do
    if (echo >"/dev/tcp/127.0.0.1/$PORT") >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.2
  done

  if [[ "$ready" -eq 1 ]]; then
    echo "READY pid=$pid address=$ADDR ui=http://$ADDR log=$LOGFILE"
  else
    if kill -0 "$pid" 2>/dev/null; then
      echo "STARTED pid=$pid address=$ADDR (warming up) log=$LOGFILE"
    else
      echo "FAILED log=$LOGFILE" >&2
      rm -f "$PIDFILE"
      exit 3
    fi
  fi
}

status() {
  if is_running; then
    local pid="unknown"
    if [[ -f "$PIDFILE" ]]; then
      pid="$(head -n 1 "$PIDFILE")"
    else
      pid="$(pgrep -f "(caido-cli|caido)" 2>/dev/null | head -n 1 || true)"
      if [[ -z "$pid" ]]; then pid="unknown"; fi
    fi
    echo "RUNNING pid=$pid address=$ADDR ui=http://$ADDR"
  else
    echo "STOPPED address=$ADDR"
    exit 1
  fi
}

url() {
  echo "http://$ADDR"
}

stop() {
  local stopped=0
  if [[ -f "$PIDFILE" ]]; then
    local pid
    pid="$(head -n 1 "$PIDFILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      if [[ -f "/proc/$pid/cmdline" ]] && grep -qiE "caido" "/proc/$pid/cmdline"; then
        kill "$pid" 2>/dev/null || true
        stopped=1
      fi
    fi
    rm -f "$PIDFILE"
  fi
  # Only terminate verified caido instances
  pkill -f "caido-cli" 2>/dev/null || true
  echo "STOPPED address=$ADDR"
}

case "$CMD" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  url) url ;;
  *) help ;;
esac
