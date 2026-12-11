#!/usr/bin/env bash
# Report which VerumX8 helpers are on PATH. Does not install anything.
set -u
rc=0
ok() { printf 'OK              %s\n' "$1"; }
miss() { printf '%-15s %s\n' "$1" "$2"; }

need=(curl jq git)
nice=(subfinder httpx katana gau interactsh-client ffuf python3)

echo "=== required ==="
for b in "${need[@]}"; do
  if command -v "$b" >/dev/null 2>&1; then ok "$b"
  else miss REQUIRED-MISSING "$b"; rc=1
  fi
done

echo "=== recon / oob / optional ==="
for b in "${nice[@]}"; do
  if command -v "$b" >/dev/null 2>&1; then ok "$b"
  else miss OPTIONAL-MISSING "$b"
  fi
done

if command -v caido-cli >/dev/null 2>&1; then
  ok "caido-cli"
elif command -v caido >/dev/null 2>&1; then
  ok "caido"
else
  miss OPTIONAL-MISSING "caido / caido-cli"
fi

if command -v python3 >/dev/null 2>&1 && python3 -c "import playwright" 2>/dev/null; then
  ok "playwright-python"
else
  miss OPTIONAL-MISSING "playwright-python"
fi

if command -v python3 >/dev/null 2>&1 && python3 -c "import playwright_stealth" 2>/dev/null; then
  ok "playwright-stealth"
else
  miss OPTIONAL-MISSING "playwright-stealth"
fi

if (echo >/dev/tcp/127.0.0.1/8080) >/dev/null 2>&1; then
  ok "local-proxy :8080"
else
  miss OPTIONAL-MISSING "local-proxy :8080"
fi

echo "NOTE presence-only; not version/health"
exit "$rc"
