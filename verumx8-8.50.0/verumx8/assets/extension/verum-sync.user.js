// ==UserScript==
// @name         VerumX8 Universal Session Sync Bridge
// @namespace    https://github.com/verumx8/session-sync
// @version      1.0.0
// @description  Automatically sync active authorization headers & cookies to VerumX8 watchdog daemon
// @match        *://*/*
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @run-at       document-start
// ==/UserScript==

(function() {
  'use strict';
  const WATCHDOG_URL = "http://127.0.0.1:8998/sync";

  // Floating UI toggle in top-right corner to select role: Actor A (Alice) or Actor B (Bob)
  function createUI() {
    if (document.getElementById("verum-role-toggle")) return;
    const div = document.createElement("div");
    div.id = "verum-role-toggle";
    div.style = "position:fixed;bottom:12px;right:12px;z-index:999999;background:#161b22;color:#fff;border:1px solid #30363d;border-radius:8px;padding:6px 10px;font-family:sans-serif;font-size:12px;box-shadow:0 4px 12px rgba(0,0,0,0.5);display:flex;align-items:center;gap:8px;";

    let role = GM_getValue("verum_actor_role", "a");

    div.innerHTML = `
      <span style="font-weight:bold;color:#58a6ff;">⚡ VerumX8:</span>
      <select id="verum-role-select" style="background:#0d1117;color:#fff;border:1px solid #30363d;border-radius:4px;padding:2px 4px;font-size:11px;">
        <option value="a" ${role === 'a' ? 'selected' : ''}>Actor A (Alice)</option>
        <option value="b" ${role === 'b' ? 'selected' : ''}>Actor B (Bob)</option>
      </select>
      <button id="verum-sync-btn" style="background:#238636;color:#fff;border:none;border-radius:4px;padding:3px 7px;cursor:pointer;font-size:11px;font-weight:600;">Sync</button>
    `;

    document.body.appendChild(div);

    document.getElementById("verum-role-select").addEventListener("change", (e) => {
      GM_setValue("verum_actor_role", e.target.value);
      syncCurrentSession();
    });

    document.getElementById("verum-sync-btn").addEventListener("click", () => {
      syncCurrentSession(true);
    });
  }

  function harvestDOMCSRF() {
    const metaSelectors = [
      'meta[name="csrf-token"]',
      'meta[name="xsrf-token"]',
      'meta[name="_csrf"]',
      'meta[name="csrf-param"]',
      'meta[name="csrf"]'
    ];
    for (const sel of metaSelectors) {
      const el = document.querySelector(sel);
      if (el && el.getAttribute("content")) {
        return el.getAttribute("content");
      }
    }
    const inputSelectors = [
      'input[name="_token"]',
      'input[name="csrfmiddlewaretoken"]',
      'input[name="csrf_token"]',
      'input[name="__RequestVerificationToken"]',
      'input[name="authenticity_token"]',
      'input[name="_csrf"]'
    ];
    for (const sel of inputSelectors) {
      const el = document.querySelector(sel);
      if (el && el.value) {
        return el.value;
      }
    }
    const cookies = document.cookie || "";
    const m = cookies.match(/(?:^|;\s*)(?:XSRF-TOKEN|CSRF-TOKEN|csrftoken|_csrf|_token)=([^;]+)/i);
    if (m && m[1]) {
      try {
        return decodeURIComponent(m[1]);
      } catch (e) {
        return m[1];
      }
    }
    return null;
  }

  function syncCurrentSession(isManual = false) {
    const role = GM_getValue("verum_actor_role", "a");
    const payload = {
      actor: role,
      url: window.location.href,
      domain: window.location.hostname,
      cookies: document.cookie,
      csrf: harvestDOMCSRF() || "",
      headers: {},
      timestamp: new Date().toISOString(),
      source: "tampermonkey_userscript"
    };

    // Check localStorage for tokens
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        const v = localStorage.getItem(k);
        if (v && typeof v === "string" && (v.startsWith("ey") || v.includes("Bearer "))) {
          payload.bearer = v.replace(/^Bearer\s+/i, "");
          break;
        }
      }
    } catch(e) {}

    GM_xmlhttpRequest({
      method: "POST",
      url: WATCHDOG_URL,
      headers: { "Content-Type": "application/json" },
      data: JSON.stringify(payload),
      onload: function(resp) {
        if (isManual) {
          const btn = document.getElementById("verum-sync-btn");
          if (btn) {
            btn.textContent = "Synced!";
            btn.style.backgroundColor = "#1f6feb";
            setTimeout(() => { btn.textContent = "Sync"; btn.style.backgroundColor = "#238636"; }, 1500);
          }
        }
      }
    });
  }

  // Intercept fetch
  const origFetch = window.fetch;
  window.fetch = async function(...args) {
    try {
      const init = args[1];
      if (init && init.headers) {
        let authHeader = null;
        let csrfHeader = null;
        if (init.headers instanceof Headers) {
          authHeader = init.headers.get("authorization") || init.headers.get("Authorization");
          csrfHeader = init.headers.get("x-csrf-token") || init.headers.get("x-xsrf-token") || init.headers.get("csrf-token");
        } else if (typeof init.headers === "object") {
          authHeader = init.headers["authorization"] || init.headers["Authorization"];
          csrfHeader = init.headers["x-csrf-token"] || init.headers["x-xsrf-token"] || init.headers["csrf-token"];
        }
        if ((authHeader && authHeader.toLowerCase().startsWith("bearer ")) || csrfHeader) {
          const role = GM_getValue("verum_actor_role", "a");
          const syncData = {
            actor: role,
            domain: window.location.hostname,
            url: window.location.href,
            cookies: document.cookie,
            timestamp: new Date().toISOString(),
            source: "fetch_interceptor"
          };
          if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
            syncData.bearer = authHeader.slice(7).trim();
          }
          if (csrfHeader) {
            syncData.csrf = csrfHeader.trim();
          } else {
            const domCsrf = harvestDOMCSRF();
            if (domCsrf) syncData.csrf = domCsrf;
          }
          GM_xmlhttpRequest({
            method: "POST",
            url: WATCHDOG_URL,
            headers: { "Content-Type": "application/json" },
            data: JSON.stringify(syncData)
          });
        }
      }
    } catch(e) {}
    return origFetch.apply(this, args);
  };

  window.addEventListener("DOMContentLoaded", createUI);
  window.addEventListener("load", () => syncCurrentSession(false));
})();
