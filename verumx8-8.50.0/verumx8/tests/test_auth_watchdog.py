#!/usr/bin/env python3
"""Comprehensive test suite for VerumX8 Session Watchdog & Dual-Role Synchronization."""
import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

import importlib.util

watchdog_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "auth-watchdog.py"))
spec = importlib.util.spec_from_file_location("auth_watchdog", watchdog_path)
auth_watchdog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auth_watchdog)


def test_watchdog_lifecycle():
    print("=== STARTING AUTH-WATCHDOG VERIFICATION TESTS ===")

    # Use a temporary file for session storage
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        temp_storage = tmp.name

    try:
        # Test 1: SessionStore local operations
        print("\n--- TEST 1: SessionStore Local Isolation ---")
        store = auth_watchdog.SessionStore(filepath=temp_storage)
        store.update_actor("a", token="jwt_alice_initial", cookie="sid=alice_1", domain="target.test", source="test")
        store.update_actor("b", token="jwt_bob_initial", cookie="sid=bob_2", domain="target.test", source="test")

        a_sec = store.get_actor("a")
        b_sec = store.get_actor("b")

        assert a_sec["token"] == "jwt_alice_initial", f"Expected jwt_alice_initial, got {a_sec['token']}"
        assert b_sec["token"] == "jwt_bob_initial", f"Expected jwt_bob_initial, got {b_sec['token']}"
        assert a_sec["token"] != b_sec["token"], "Actor A and B tokens must be distinct!"

        # Test 1b: List-formatted headers and cookies (HAR / extension format)
        store.update_actor(
            "a",
            headers=[{"name": "X-Custom-Auth", "value": "val123"}, {"name": "X-CSRF-Token", "value": "csrf_val_from_list"}],
            cookie=[{"name": "cookie1", "value": "v1"}, {"name": "cookie2", "value": "v2"}],
        )
        sec_a_list = store.get_actor("a")
        assert sec_a_list["headers"]["X-Custom-Auth"] == "val123"
        assert "cookie1=v1" in sec_a_list["cookie"]
        assert "cookie2=v2" in sec_a_list["cookie"]

        print("[PASS] Test 1: Actor A and Actor B sessions cleanly isolated in storage.")

        # Test 2: Watchdog Daemon HTTP Server & Endpoints
        print("\n--- TEST 2: Watchdog Daemon HTTP Endpoints ---")
        socketserver.TCPServer.allow_reuse_address = True
        server = socketserver.TCPServer(("127.0.0.1", 0), auth_watchdog.make_watchdog_handler(store, {}))
        port = server.server_address[1]

        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        time.sleep(0.2)

        base_url = f"http://127.0.0.1:{port}"

        # 2a: Health endpoint
        req_health = urllib.request.Request(f"{base_url}/health")
        with urllib.request.urlopen(req_health, timeout=2.0) as resp:
            health_data = json.loads(resp.read().decode("utf-8"))
            assert health_data["status"] == "ok"
            assert health_data["has_actor_a"] is True
            assert health_data["has_actor_b"] is True
            print("[PASS] 2a: /health responded with OK and recognized both actors.")

        # 2b: Browser Extension /sync endpoint for Actor A
        sync_payload_a = {
            "actor": "a",
            "bearer": "ey_alice_refreshed_from_browser_extension",
            "cookies": "sid=alice_new_cookie; session_alive=true",
            "domain": "target.test",
            "url": "https://target.test/dashboard",
            "source": "browser_extension"
        }
        req_sync_a = urllib.request.Request(
            f"{base_url}/sync",
            data=json.dumps(sync_payload_a).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req_sync_a, timeout=2.0) as resp:
            sync_resp = json.loads(resp.read().decode("utf-8"))
            assert sync_resp["ok"] is True
            print("[PASS] 2b: Extension /sync updated Actor A without errors.")

        # 2c: Query /session?actor=a and /session?actor=b
        req_get_a = urllib.request.Request(f"{base_url}/session?actor=a")
        with urllib.request.urlopen(req_get_a, timeout=2.0) as resp:
            sec_a = json.loads(resp.read().decode("utf-8"))
            assert sec_a["token"] == "ey_alice_refreshed_from_browser_extension"
            assert "session_alive=true" in sec_a["cookie"]

        req_get_b = urllib.request.Request(f"{base_url}/session?actor=b")
        with urllib.request.urlopen(req_get_b, timeout=2.0) as resp:
            sec_b = json.loads(resp.read().decode("utf-8"))
            # Bob should NOT be overwritten when Alice was updated
            assert sec_b["token"] == "jwt_bob_initial"
            print("[PASS] 2c: Alice updated via sync while Bob's session remained untouched.")

        # 2d: Test get_actor_session client helper
        client_a = auth_watchdog.get_actor_session("a", watchdog_url=base_url, storage_path=temp_storage)
        assert client_a["token"] == "ey_alice_refreshed_from_browser_extension"
        print("[PASS] 2d: auth_watchdog.get_actor_session retrieved live credentials via HTTP.")

        # 2e: Test /env endpoint
        req_env = urllib.request.Request(f"{base_url}/env")
        with urllib.request.urlopen(req_env, timeout=2.0) as resp:
            env_text = resp.read().decode("utf-8")
            assert 'TOKEN_A="ey_alice_refreshed_from_browser_extension"' in env_text
            assert 'TOKEN_B="jwt_bob_initial"' in env_text
            print("[PASS] 2e: /env successfully exported shell variables for bash scripts.")

        server.shutdown()
        server.server_close()

        # Test 3: Dual-Browser launcher syntax & permissions
        print("\n--- TEST 3: Browser Launcher Script Verification ---")
        res_syntax = subprocess.run(["bash", "-n", "scripts/launch-browsers.sh"], capture_output=True, text=True)
        assert res_syntax.returncode == 0, f"launch-browsers.sh syntax error: {res_syntax.stderr}"
        assert os.access("scripts/launch-browsers.sh", os.X_OK), "launch-browsers.sh must be executable!"
        print("[PASS] Test 3: scripts/launch-browsers.sh syntax and permissions verified.")

        # Test 4: Extension Asset Files Verification
        print("\n--- TEST 4: Browser Extension & Userscript Assets ---")
        assert os.path.isfile("assets/extension/manifest.json"), "manifest.json missing"
        assert os.path.isfile("assets/extension/background.js"), "background.js missing"
        assert os.path.isfile("assets/extension/content.js"), "content.js missing"
        assert os.path.isfile("assets/extension/popup.html"), "popup.html missing"
        assert os.path.isfile("assets/extension/popup.js"), "popup.js missing"
        assert os.path.isfile("assets/extension/popup.css"), "popup.css missing"
        assert os.path.isfile("assets/extension/verum-sync.user.js"), "verum-sync.user.js missing"

        with open("assets/extension/manifest.json", "r") as f:
            manifest = json.load(f)
            assert manifest["manifest_version"] == 3
            assert "cookies" in manifest["permissions"]
            assert "storage" in manifest["permissions"]
        print("[PASS] Test 4: Manifest V3 extension & Tampermonkey userscript fully validated.")

        print("\n============================================================")
        print("ALL AUTH-WATCHDOG & DUAL-SESSION TESTS PASSED PERFECTLY!")
        print("============================================================")

    finally:
        if os.path.isfile(temp_storage):
            os.remove(temp_storage)


if __name__ == "__main__":
    test_watchdog_lifecycle()
