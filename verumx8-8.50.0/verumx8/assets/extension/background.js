// VerumX8 Background Service Worker
const DEFAULT_WATCHDOG_URL = "http://127.0.0.1:8998/sync";

// Handle messages from content script and popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SYNC_SESSION") {
    handleSyncSession(message.data, sender.tab, sendResponse);
    return true; // Keep message channel open for async response
  }
  if (message.type === "MANUAL_SYNC") {
    handleManualSync(sendResponse);
    return true;
  }
});

async function handleSyncSession(payload, tab, sendResponse) {
  try {
    const config = await chrome.storage.local.get(["actorRole", "autoSyncEnabled", "watchdogUrl"]);
    const role = config.actorRole || payload.actor || "a";
    const targetUrl = config.watchdogUrl || DEFAULT_WATCHDOG_URL;

    // Enhance cookies using chrome.cookies API (including HttpOnly cookies)
    if (tab && tab.url) {
      try {
        const urlObj = new URL(tab.url);
        const allCookies = await chrome.cookies.getAll({ domain: urlObj.hostname });
        if (allCookies && allCookies.length > 0) {
          const cookieStr = allCookies.map(c => `${c.name}=${c.value}`).join("; ");
          payload.cookies = cookieStr;
          payload.cookie_count = allCookies.length;
        }
      } catch (err) {
        console.warn("[VerumX8] Failed to read cookies via API:", err);
      }
    }

    payload.actor = role;

    // Send payload to local Watchdog daemon
    const resp = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });

    const resJson = await resp.json();
    if (sendResponse) sendResponse({ ok: true, watchdog: resJson });
  } catch (err) {
    console.error("[VerumX8] Sync error:", err);
    if (sendResponse) sendResponse({ ok: false, error: err.toString() });
  }
}

async function handleManualSync(sendResponse) {
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!activeTab || !activeTab.url) {
      sendResponse({ ok: false, error: "No active tab found" });
      return;
    }

    const payload = {
      url: activeTab.url,
      domain: new URL(activeTab.url).hostname,
      headers: {},
      timestamp: new Date().toISOString()
    };

    await handleSyncSession(payload, activeTab, sendResponse);
  } catch (err) {
    sendResponse({ ok: false, error: err.toString() });
  }
}
