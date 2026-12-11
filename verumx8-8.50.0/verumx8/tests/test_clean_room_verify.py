#!/usr/bin/env python3
"""Comprehensive test suite for VerumX8 Clean-Room Deterministic A-B-A Replay Validator.
Tests Read-IDOR/BOLA verification, Stateful Write-IDOR A-B-A readback differential (Critic Rules 16 & 17),
and Anti-CSRF harvesting & injection (Critic Rule 7).
"""
from __future__ import annotations

import copy
import http.server
import json
import os
import re
import socketserver
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

clean_room_verify_mod = load("clean_room_verify", "clean-room-verify.py")
substitute_id = clean_room_verify_mod.substitute_id
substitute_id_in_body = clean_room_verify_mod.substitute_id_in_body
clean_fetch = clean_room_verify_mod.clean_fetch
clean_room_verify = clean_room_verify_mod.clean_room_verify


class ThreadedMockCleanRoomServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class CleanRoomMockHandler(http.server.BaseHTTPRequestHandler):
    """Mock API Server supporting Read-IDOR, Write-IDOR (PUT, DELETE, POST),

    CSRF protection, and Defended Endpoints.
    """

    def log_message(self, format, *args):
        pass

    def _get_actor(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if "tok_alice" in auth or "bearer_a" in auth:
            return "alice"
        if "tok_bob" in auth or "bearer_b" in auth:
            return "bob"
        cookie = self.headers.get("Cookie", "")
        if "sess_alice" in cookie or "actor=alice" in cookie:
            return "alice"
        if "sess_bob" in cookie or "actor=bob" in cookie:
            return "bob"
        return None

    def _check_csrf(self) -> bool:
        csrf = (
            self.headers.get("X-CSRF-Token")
            or self.headers.get("X-XSRF-Token")
            or self.headers.get("CSRF-Token")
        )
        return csrf in {"csrf_token_alice", "csrf_token_bob", "valid_csrf"}

    def do_GET(self):
        actor = self._get_actor()

        # CSRF token harvesting endpoint (HTML or JSON)
        if self.path == "/csrf-harvest":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-CSRF-Token", "valid_csrf")
            self.end_headers()
            self.wfile.write(b'<html><head><meta name="csrf-token" content="valid_csrf"></head><body></body></html>')
            return

        # Public endpoint
        if self.path.startswith("/api/public/data"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"site": "public_info", "status": "ok"}')
            return

        # Dead session endpoint
        if self.path.startswith("/api/dead-session"):
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "Session expired"}')
            return

        # Endpoint with cache header behavior
        if self.path.startswith("/api/cached/users/101"):
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            if "_cb=" in self.path:
                # Cache-busted origin check denies Bob!
                if actor == "bob":
                    self.send_response(403)
                    self.end_headers()
                    return
            # Non-busted request returns cached data
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("CF-Cache-Status", "HIT")
            self.end_headers()
            self.wfile.write(b'{"id": "101", "name": "Alice Cached"}')
            return

        # Read-IDOR vulnerable endpoint: /api/read-idor/users/{id}
        m_read = re.match(r"^/api/read-idor/users/([^/?]+)", self.path)
        if m_read:
            uid = m_read.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            # Server returns user data for both alice and bob!
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": uid, "username": f"user_{uid}", "email": f"{uid}@test.local"}).encode())
            return

        # Properly defended Read endpoint: /api/secure/users/{id}
        m_sec = re.match(r"^/api/secure/users/([^/?]+)", self.path)
        if m_sec:
            uid = m_sec.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            if uid == "101" and actor != "alice":
                self.send_response(403)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": uid, "username": f"user_{uid}"}).encode())
            return

        # Same-object (shared data) endpoint: /api/shared/profile
        if self.path.startswith("/api/shared/profile"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"company": "AcmeCorp", "tier": "enterprise"}')
            return

        # Readback for Write-IDOR User profile: /api/write-idor/users/{id}
        m_w_user = re.match(r"^/api/write-idor/users/([^/?]+)", self.path)
        if m_w_user:
            uid = m_w_user.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            if uid in self.server.db_users:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(self.server.db_users[uid]).encode())
                return
            self.send_response(404)
            self.end_headers()
            return

        # Readback for Items: /api/write-idor/items/{id}
        m_item = re.match(r"^/api/write-idor/items/([^/?]+)", self.path)
        if m_item:
            iid = m_item.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            if iid in self.server.db_items:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(self.server.db_items[iid]).encode())
                return
            self.send_response(404)
            self.end_headers()
            return

        # Readback for Workspace members: /api/workspaces/{id}/members
        m_ws = re.match(r"^/api/workspaces/([^/?]+)/members", self.path)
        if m_ws:
            ws_id = m_ws.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            if ws_id in self.server.db_workspaces:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(self.server.db_workspaces[ws_id]).encode())
                return
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        actor = self._get_actor()
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

        # CSRF Protected endpoint: /api/csrf-protected/users/{id}
        if "/api/csrf-protected/users/" in self.path:
            if not self._check_csrf():
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "CSRF token mismatch"}')
                return
            m = re.match(r"^/api/csrf-protected/users/([^/?]+)", self.path)
            uid = m.group(1) if m else ""
            try:
                data = json.loads(raw_body)
                if uid in self.server.db_users:
                    self.server.db_users[uid].update(data)
            except Exception:
                pass
            self.send_response(204)
            self.end_headers()
            return

        # Properly defended mutating endpoint: /api/secure-write/users/{id}
        if "/api/secure-write/users/" in self.path:
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            m = re.match(r"^/api/secure-write/users/([^/?]+)", self.path)
            uid = m.group(1) if m else ""
            if uid == "101" and actor != "alice":
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Forbidden: not owner"}')
                return
            self.send_response(204)
            self.end_headers()
            return

        # No-op mutating endpoint: returns 200/204 but does NOT persist change (Kill-list #16/17)
        if "/api/noop-write/users/" in self.path:
            self.send_response(204)
            self.end_headers()
            return

        # Vulnerable Write-IDOR endpoint: /api/write-idor/users/{id}
        m_w = re.match(r"^/api/write-idor/users/([^/?]+)", self.path)
        if m_w:
            uid = m_w.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            try:
                data = json.loads(raw_body)
                if uid in self.server.db_users:
                    self.server.db_users[uid].update(data)
            except Exception:
                pass
            # Server returns 204 No Content (No id_a in body!)
            self.send_response(204)
            self.end_headers()
            return

        # Public mutating endpoint
        if "/api/public-write/items/" in self.path:
            m = re.match(r"^/api/public-write/items/([^/?]+)", self.path)
            iid = m.group(1) if m else ""
            try:
                data = json.loads(raw_body)
                if iid in self.server.db_items:
                    self.server.db_items[iid].update(data)
            except Exception:
                pass
            self.send_response(200)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def do_DELETE(self):
        actor = self._get_actor()

        # Vulnerable DELETE Write-IDOR endpoint: /api/write-idor/items/{id}
        m_del = re.match(r"^/api/write-idor/items/([^/?]+)", self.path)
        if m_del:
            iid = m_del.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            if iid in self.server.db_items:
                del self.server.db_items[iid]
            self.send_response(204)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        actor = self._get_actor()
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

        # POST /api/workspaces/{id}/members (Write-IDOR adding member)
        m_ws = re.match(r"^/api/workspaces/([^/?]+)/members", self.path)
        if m_ws:
            ws_id = m_ws.group(1)
            if not actor:
                self.send_response(401)
                self.end_headers()
                return
            try:
                data = json.loads(raw_body)
                if ws_id in self.server.db_workspaces:
                    self.server.db_workspaces[ws_id]["members"].append(data.get("member", "attacker"))
            except Exception:
                pass
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "member_added"}')
            return

        self.send_response(404)
        self.end_headers()


class BaseCleanRoomTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadedMockCleanRoomServer(("127.0.0.1", 0), CleanRoomMockHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        # Reset server databases before each test
        self.server.db_users = {
            "101": {"id": "101", "name": "Alice", "role": "user"},
            "102": {"id": "102", "name": "Bob", "role": "user"},
        }
        self.server.db_items = {
            "101": {"id": "101", "title": "Alice Project Document"},
            "102": {"id": "102", "title": "Bob Project Document"},
        }
        self.server.db_workspaces = {
            "101": {"id": "101", "members": ["alice"]},
            "102": {"id": "102", "members": ["bob"]},
        }


class TestCleanRoomHelpers(unittest.TestCase):
    def test_substitute_id(self):
        self.assertEqual(substitute_id("https://api.test/users/{id}", "101"), "https://api.test/users/101")
        self.assertEqual(substitute_id("https://api.test/users/{user_id}/items", "usr_alice"), "https://api.test/users/usr_alice/items")
        self.assertEqual(substitute_id("https://api.test/accounts/:id/bills", "99"), "https://api.test/accounts/99/bills")

    def test_substitute_id_in_body(self):
        body = '{"user_id": "{id}", "name": "test"}'
        self.assertEqual(substitute_id_in_body(body, "101"), '{"user_id": "101", "name": "test"}')

        body2 = '{"user_id": "101", "name": "test"}'
        self.assertEqual(substitute_id_in_body(body2, "102", old_id="101"), '{"user_id": "102", "name": "test"}')


class TestCleanRoomReadIDOR(BaseCleanRoomTestCase):
    def test_read_idor_survives(self):
        """Valid Read-IDOR where Actor B reads Actor A's user data."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/read-idor/users/101",
            method="GET",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "SURVIVES")
        self.assertEqual(res["evidence"]["critic_verdict"], "SURVIVES")

    def test_read_idor_refuted_public_by_design(self):
        """Unauthenticated request returns same data as Actor A -> REFUTED_PUBLIC_BY_DESIGN."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/public/data",
            method="GET",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "REFUTED_PUBLIC_BY_DESIGN")

    def test_read_idor_refuted_properly_isolated(self):
        """Defended endpoint where Actor B gets 403 -> REFUTED_PROPERLY_ISOLATED."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/secure/users/101",
            method="GET",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "REFUTED_PROPERLY_ISOLATED")

    def test_read_idor_refuted_dead_session(self):
        """Actor A session is dead (401) -> REFUTED_DEAD_SESSION (Critic Rule 35)."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/dead-session",
            method="GET",
            bearer_a="expired_token",
            bearer_b="tok_bob",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "REFUTED_DEAD_SESSION")

    def test_read_idor_weak_cache_artifact(self):
        """Data served from cache, but cache-busted origin check denies Bob -> WEAK_CACHE_ARTIFACT."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/cached/users/101",
            method="GET",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "WEAK_CACHE_ARTIFACT")


class TestCleanRoomWriteIDOR(BaseCleanRoomTestCase):
    def test_write_idor_put_204_survives_with_readback(self):
        """Write-IDOR where Actor B updates Actor A's role via PUT.
        Server returns 204 No Content (no id_a in body).
        Readback differential confirms persistent state mutation.
        MUST SURVIVE (NOT falsely rejected as REFUTED_NO_DATA_LEAK)!
        """
        res = clean_room_verify(
            url=f"{self.base_url}/api/write-idor/users/101",
            method="PUT",
            body='{"role": "admin"}',
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "SURVIVES")
        self.assertEqual(self.server.db_users["101"]["role"], "admin")
        self.assertEqual(res["evidence"]["mutation_type"], "PUT")
        self.assertEqual(res["evidence"]["b_status"], 204)

    def test_write_idor_delete_204_survives_with_readback(self):
        """Write-IDOR where Actor B deletes Actor A's document via DELETE.
        Server returns 204 No Content.
        Readback differential confirms resource deleted (200 -> 404).
        MUST SURVIVE!
        """
        res = clean_room_verify(
            url=f"{self.base_url}/api/write-idor/items/101",
            method="DELETE",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "SURVIVES")
        self.assertNotIn("101", self.server.db_items)
        self.assertEqual(res["evidence"]["mutation_type"], "DELETE")
        self.assertEqual(res["evidence"]["post_status"], 404)

    def test_write_idor_post_with_readback_url(self):
        """Write-IDOR where Actor B adds member to Actor A's workspace via POST.
        Readback target URL explicitly given via readback_url.
        """
        res = clean_room_verify(
            url=f"{self.base_url}/api/workspaces/101/members",
            method="POST",
            body='{"member": "attacker_bob"}',
            readback_url=f"{self.base_url}/api/workspaces/101/members",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "SURVIVES")
        self.assertIn("attacker_bob", self.server.db_workspaces["101"]["members"])

    def test_write_idor_refuted_no_state_change(self):
        """No-op mutating endpoint: returns 204 but state does not change.
        MUST BE REFUTED_NO_STATE_CHANGE (Critic Rule 16 & 17).
        """
        res = clean_room_verify(
            url=f"{self.base_url}/api/noop-write/users/101",
            method="PUT",
            body='{"role": "superadmin"}',
            readback_url=f"{self.base_url}/api/write-idor/users/101",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "REFUTED_NO_STATE_CHANGE")

    def test_write_idor_refuted_properly_isolated(self):
        """Defended mutating endpoint: Bob receives 403 Forbidden -> REFUTED_PROPERLY_ISOLATED."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/secure-write/users/101",
            method="PUT",
            body='{"role": "admin"}',
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "REFUTED_PROPERLY_ISOLATED")

    def test_write_idor_blocked_csrf_rejected(self):
        """Server rejects Actor B cross-tenant mutation with CSRF token mismatch (403).
        MUST be categorized as BLOCKED_CSRF_REJECTED (Critic Rule 7), NOT REFUTED_PROPERLY_ISOLATED!
        """
        res = clean_room_verify(
            url=f"{self.base_url}/api/csrf-protected/users/101",
            method="PUT",
            body='{"role": "admin"}',
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            csrf_a="valid_csrf",
            csrf_b="invalid_csrf",
            auto_csrf=False,
            id_a="101",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "BLOCKED_CSRF_REJECTED")

    def test_write_idor_with_valid_csrf_survives(self):
        """When valid CSRF token is provided via csrf_b, mutation succeeds and state change is confirmed."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/csrf-protected/users/101",
            method="PUT",
            body='{"role": "admin"}',
            readback_url=f"{self.base_url}/api/write-idor/users/101",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            csrf_a="valid_csrf",
            csrf_b="valid_csrf",
            id_a="101",
            id_b="102",
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "SURVIVES")
        self.assertEqual(self.server.db_users["101"]["role"], "admin")

    def test_write_idor_unauthenticated_mutates_refuted_public(self):
        """Unauthenticated request mutates resource -> REFUTED_PUBLIC_BY_DESIGN (Kill-list #1 & #28)."""
        res = clean_room_verify(
            url=f"{self.base_url}/api/public-write/items/101",
            method="PUT",
            body='{"title": "Unauthenticated Deface"}',
            readback_url=f"{self.base_url}/api/write-idor/items/101",
            bearer_a="tok_alice",
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "REFUTED_PUBLIC_BY_DESIGN")


if __name__ == "__main__":
    unittest.main()
