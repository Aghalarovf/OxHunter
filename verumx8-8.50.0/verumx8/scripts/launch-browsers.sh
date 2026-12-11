#!/usr/bin/env bash
# VerumX8 Dual-Session Browser Launcher
# Launches two completely isolated browser instances (Actor A & Actor B)
# with the VerumX8 Session Sync Extension preloaded and persistent profile storage.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
EXT_DIR="${ROOT_DIR}/assets/extension"
PROFILES_BASE="${HOME}/.verum-profiles"

PROFILE_A="${PROFILES_BASE}/actor-a"
PROFILE_B="${PROFILES_BASE}/actor-b"

mkdir -p "${PROFILE_A}" "${PROFILE_B}"

TARGET_URL=""
MODE="all"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --actor-a|-a|a)
      MODE="a"
      shift
      ;;
    --actor-b|-b|b)
      MODE="b"
      shift
      ;;
    --all)
      MODE="all"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [OPTIONS] [TARGET_URL]"
      echo "  --actor-a, -a    Launch only Actor A (Alice)"
      echo "  --actor-b, -b    Launch only Actor B (Bob)"
      echo "  --all            Launch both Actor A & Actor B (default)"
      exit 0
      ;;
    *)
      if [[ -z "$TARGET_URL" ]]; then
        TARGET_URL="$1"
      fi
      shift
      ;;
  esac
done

# Detect available Chromium-based browser
BROWSER_BIN=""
for b in google-chrome google-chrome-stable chromium chromium-browser brave-browser brave; do
  if command -v "$b" >/dev/null 2>&1; then
    BROWSER_BIN="$b"
    break
  fi
done

if [[ -z "${BROWSER_BIN}" ]]; then
  echo "[-] ERROR: No Chromium-based browser found (google-chrome, chromium, brave)." >&2
  echo "[*] Please install Chromium: sudo apt-get install -y chromium" >&2
  exit 1
fi

echo "============================================================"
echo "⚡ VERUMX8 DUAL-SESSION BROWSER LAUNCHER"
echo "============================================================"
echo "[*] Browser Binary      : ${BROWSER_BIN}"
echo "[*] Extension Directory : ${EXT_DIR}"
echo "[*] Profile A (Alice)   : ${PROFILE_A}"
echo "[*] Profile B (Bob)     : ${PROFILE_B}"
if [[ -n "${TARGET_URL}" ]]; then
  echo "[*] Target URL          : ${TARGET_URL}"
fi
echo "============================================================"

# Common flags to isolate sessions and load extension
COMMON_FLAGS=(
  "--no-first-run"
  "--no-default-browser-check"
  "--disable-sync"
  "--disable-background-networking"
  "--load-extension=${EXT_DIR}"
)

# Root / container sandbox evasion
if [[ "$(id -u)" -eq 0 ]]; then
  COMMON_FLAGS+=(
    "--no-sandbox"
    "--disable-dev-shm-usage"
    "--disable-gpu"
  )
fi

# Check for graphical display
if [[ -z "${DISPLAY:-}" ]] && [[ -z "${WAYLAND_DISPLAY:-}" ]]; then
  echo "[!] WARNING: No graphical display detected (DISPLAY is not set)."
  echo "[*] If you are on a remote server, you can use xvfb or connect via VNC/X11 forwarding:"
  echo "    xvfb-run -a bash scripts/launch-browsers.sh ${TARGET_URL}"
  echo "[*] Alternatively, use Playwright headless sensor: python3 scripts/browser-sensor.py"
fi

launch_actor_a() {
  echo "[+] Launching Actor A (Alice - Left Window)..."
  "${BROWSER_BIN}" \
    --user-data-dir="${PROFILE_A}" \
    --window-position=0,0 \
    --window-size=960,1080 \
    "${COMMON_FLAGS[@]}" \
    ${TARGET_URL:+"${TARGET_URL}"} >/dev/null 2>&1 &
  local pid=$!
  sleep 0.3
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "[!] WARNING: Actor A browser process ($pid) exited immediately. Check DISPLAY or sandbox permissions." >&2
  fi
}

launch_actor_b() {
  echo "[+] Launching Actor B (Bob - Right Window)..."
  "${BROWSER_BIN}" \
    --user-data-dir="${PROFILE_B}" \
    --window-position=960,0 \
    --window-size=960,1080 \
    "${COMMON_FLAGS[@]}" \
    ${TARGET_URL:+"${TARGET_URL}"} >/dev/null 2>&1 &
  local pid=$!
  sleep 0.3
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "[!] WARNING: Actor B browser process ($pid) exited immediately. Check DISPLAY or sandbox permissions." >&2
  fi
}

if [[ "${MODE}" == "a" ]]; then
  launch_actor_a
elif [[ "${MODE}" == "b" ]]; then
  launch_actor_b
else
  launch_actor_a
  sleep 1
  launch_actor_b
fi

echo ""
echo "[✓] Browser windows successfully launched!"
echo "[*] Note: Sessions are permanently isolated in ~/.verum-profiles/"
echo "    - You will NEVER be logged out when switching between users."
echo "    - In Window 1: Extension syncs as Actor A."
echo "    - In Window 2: Extension syncs as Actor B."
echo "[*] Make sure Watchdog is active: python3 scripts/auth-watchdog.py daemon"
