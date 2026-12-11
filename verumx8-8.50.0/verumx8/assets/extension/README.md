# VerumX8 Universal Session Sync Extension

Perpetual dual-session sync bridge between web browsers and VerumX8 CLI testing tools.

## Features
- **Dual Actor Isolation:** Configure Window 1 as **Actor A (Alice)** and Window 2 as **Actor B (Bob)**.
- **Automatic Token Interception:** Seamlessly captures Bearer tokens (JWTs) from React/Angular SPA `fetch`/`XHR` calls, plus HttpOnly cookies.
- **Dynamic Anti-CSRF Harvesting:** Extracts volatile CSRF tokens from HTML `<meta>` tags (`csrf-token`, `_csrf`), hidden form inputs (`_token`, `csrfmiddlewaretoken`), cookies (`csrftoken`, `XSRF-TOKEN`), and AJAX headers.
- **Local Bridge Sync:** Automatically posts updated credentials and CSRF tokens to `http://127.0.0.1:8998/sync`.
- **Perpetual Keep-Alive:** Coordinates with `scripts/auth-watchdog.py` to prevent session timeouts during long vulnerability scans.

## Quick Installation (Chrome / Brave / Edge)
1. Open `chrome://extensions/` (or `brave://extensions/`).
2. Toggle **Developer mode** in the top right.
3. Click **Load unpacked** and select this directory: `assets/extension/`.
4. In the extension popup, select whether this browser window is **Actor A (Alice)** or **Actor B (Bob)**.

## Universal Userscript (Firefox / Safari / Tampermonkey)
If you prefer not to use Developer mode or use Firefox/Safari:
1. Open Tampermonkey / Violentmonkey.
2. Create a new script and paste the contents of `verum-sync.user.js`.
3. Use the floating widget in the bottom-right corner to select Actor A or Actor B.
