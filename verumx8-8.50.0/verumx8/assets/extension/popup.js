document.addEventListener("DOMContentLoaded", async () => {
  const WATCHDOG_BASE = "http://127.0.0.1:8998";
  const statusBadge = document.getElementById("status-badge");
  const cardActorA = document.getElementById("card-actor-a");
  const cardActorB = document.getElementById("card-actor-b");
  const domainEl = document.getElementById("current-domain");
  const tokenEl = document.getElementById("token-preview");
  const cookieStatusEl = document.getElementById("cookie-status");
  const lastSyncEl = document.getElementById("last-sync-time");
  const btnSync = document.getElementById("btn-sync");
  const chkAutoSync = document.getElementById("chk-auto-sync");

  // Load config
  const config = await chrome.storage.local.get(["actorRole", "autoSyncEnabled", "lastSyncTime", "lastToken"]);
  let currentRole = config.actorRole || "a";
  chkAutoSync.checked = config.autoSyncEnabled !== false;

  updateRoleUI(currentRole);

  if (config.lastSyncTime) {
    lastSyncEl.textContent = new Date(config.lastSyncTime).toLocaleTimeString();
  }
  if (config.lastToken) {
    tokenEl.textContent = config.lastToken.slice(0, 16) + "...";
  }

  // Check Watchdog Server Health
  checkWatchdogHealth();

  // Inspect Active Tab
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeTab && activeTab.url) {
    try {
      const urlObj = new URL(activeTab.url);
      domainEl.textContent = urlObj.hostname;

      // Count cookies
      const cookies = await chrome.cookies.getAll({ domain: urlObj.hostname });
      cookieStatusEl.textContent = `${cookies.length} cookies captured`;
    } catch (e) {
      domainEl.textContent = "Unavailable";
    }
  }

  // Event Listeners for Role Selection
  cardActorA.addEventListener("click", () => setRole("a"));
  cardActorB.addEventListener("click", () => setRole("b"));

  chkAutoSync.addEventListener("change", () => {
    chrome.storage.local.set({ autoSyncEnabled: chkAutoSync.checked });
  });

  btnSync.addEventListener("click", async () => {
    btnSync.disabled = true;
    btnSync.textContent = "Syncing...";
    chrome.runtime.sendMessage({ type: "MANUAL_SYNC" }, (res) => {
      btnSync.disabled = false;
      btnSync.textContent = "⚡ Sync Current Session";
      if (res && res.ok) {
        const now = new Date().toISOString();
        lastSyncEl.textContent = new Date(now).toLocaleTimeString();
        chrome.storage.local.set({ lastSyncTime: now });
        checkWatchdogHealth();
      } else {
        alert("Sync error: Watchdog is offline or unreachable.");
      }
    });
  });

  function updateRoleUI(role) {
    cardActorA.classList.toggle("selected", role === "a");
    cardActorB.classList.toggle("selected", role === "b");
    const radioA = cardActorA.querySelector("input");
    const radioB = cardActorB.querySelector("input");
    if (radioA) radioA.checked = role === "a";
    if (radioB) radioB.checked = role === "b";
  }

  function setRole(role) {
    currentRole = role;
    updateRoleUI(role);
    chrome.storage.local.set({ actorRole: role });
  }

  async function checkWatchdogHealth() {
    try {
      const resp = await fetch(`${WATCHDOG_BASE}/health`, { method: "GET" });
      if (resp.ok) {
        statusBadge.textContent = "Online (8998)";
        statusBadge.className = "badge badge-online";
      } else {
        statusBadge.textContent = "Offline";
        statusBadge.className = "badge badge-offline";
      }
    } catch (e) {
      statusBadge.textContent = "Offline";
      statusBadge.className = "badge badge-offline";
    }
  }
});
