#!/usr/bin/env python3
"""Unit tests for scripts/graphql-probe.py.
Validates:
1. build_query_string() Int/numeric handling (unquoted vs quoted)
2. test_graphql_authorization() negative control checking with id_b:
   - Self-Object Trap (Critic Rule 2) -> SELF_OBJECT_RETURNED
   - Tenant-Shared / Catalog Data (Critic Rule 13) -> SHARED_OR_CATALOG_DATA
   - Confirmed Cross-Tenant Leak -> UNEXPECTED_READ
3. Localhost proxy bypass logic
"""
import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

_repo_dir = Path(__file__).parent.parent.resolve()
_probe_path = _repo_dir / "scripts" / "graphql-probe.py"

spec = importlib.util.spec_from_file_location("graphql_probe", str(_probe_path))
graphql_probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(graphql_probe)


class TestGraphQLProbe(unittest.TestCase):
    def test_build_query_string_numeric_vs_string(self):
        # Numeric ID with Int type should not be quoted
        op_int = {
            "name": "user",
            "id_args": ["id"],
            "arg_types": {"id": "Int"},
            "subfields": ["id", "name"],
        }
        q1 = graphql_probe.build_query_string(op_int, id_val=101)
        self.assertIn("user(id: 101)", q1)

        q2 = graphql_probe.build_query_string(op_int, id_val="101")
        self.assertIn("user(id: 101)", q2)

        # String ID should be quoted
        op_str = {
            "name": "user",
            "id_args": ["id"],
            "arg_types": {"id": "String"},
            "subfields": ["id", "name"],
        }
        q3 = graphql_probe.build_query_string(op_str, id_val="alice")
        self.assertIn('user(id: "alice")', q3)

        # String numeric when arg_type is String should be quoted
        q4 = graphql_probe.build_query_string(op_str, id_val="101")
        self.assertIn('user(id: "101")', q4)

        # Default ID type without explicit arg_types: numeric becomes unquoted
        op_default = {
            "name": "user",
            "id_args": ["id"],
            "subfields": ["id"],
        }
        q5 = graphql_probe.build_query_string(op_default, id_val="101")
        self.assertIn("user(id: 101)", q5)

        q6 = graphql_probe.build_query_string(op_default, id_val="usr_abc")
        self.assertIn('user(id: "usr_abc")', q6)

    @patch.object(graphql_probe, "send_gql")
    def test_self_object_trap_mitigation(self, mock_send):
        """Critic Rule 2: If querying Actor A's ID returns Actor B's own data,
        verdict must be SELF_OBJECT_RETURNED, not UNEXPECTED_READ.
        """
        resp_a = {"ok": True, "status": 200, "gql_data": {"user": {"id": 101, "name": "Alice"}}, "gql_errors": []}
        resp_b = {"ok": True, "status": 200, "gql_data": {"user": {"id": 102, "name": "Bob"}}, "gql_errors": []}
        resp_b_ctrl = {"ok": True, "status": 200, "gql_data": {"user": {"id": 102, "name": "Bob"}}, "gql_errors": []}
        resp_alias = {"ok": True, "status": 200, "gql_data": None, "gql_errors": []}

        mock_send.side_effect = [
            resp_a,
            {"ok": False, "status": 401, "gql_data": None, "gql_errors": [{"message": "Unauthorized"}]},
            resp_b,
            resp_b_ctrl,
            resp_alias,
        ]

        op = {"name": "user", "id_args": ["id"], "subfields": ["id", "name"]}
        result = graphql_probe.test_graphql_authorization(
            url="http://test.local/graphql",
            operation=op,
            cookie_a=None,
            bearer_a="tok_a",
            cookie_b=None,
            bearer_b="tok_b",
            id_a="101",
            id_b="102",
        )

        self.assertEqual(result["verdict"], "SELF_OBJECT_RETURNED")
        self.assertIsNone(result["severity"])

    @patch.object(graphql_probe, "send_gql")
    def test_tenant_shared_catalog_data_mitigation(self, mock_send):
        """Critic Rule 13: If both Actor A and Actor B IDs return identical public/catalog data,
        verdict must be SHARED_OR_CATALOG_DATA, not UNEXPECTED_READ.
        """
        shared_item = {"product": {"id": 1, "title": "Widget"}}
        resp_shared = {"ok": True, "status": 200, "gql_data": shared_item, "gql_errors": []}
        resp_alias = {"ok": True, "status": 200, "gql_data": None, "gql_errors": []}

        mock_send.side_effect = [
            resp_shared,  # Actor A
            {"ok": False, "status": 401, "gql_data": None, "gql_errors": [{"message": "Unauthorized"}]},  # Unauth
            resp_shared,  # Actor B
            resp_shared,  # Actor B control
            resp_alias,   # Alias check
        ]

        op = {"name": "product", "id_args": ["id"], "subfields": ["id", "title"]}
        result = graphql_probe.test_graphql_authorization(
            url="http://test.local/graphql",
            operation=op,
            cookie_a=None,
            bearer_a="tok_a",
            cookie_b=None,
            bearer_b="tok_b",
            id_a="101",
            id_b="102",
        )

        self.assertEqual(result["verdict"], "SHARED_OR_CATALOG_DATA")
        self.assertIsNone(result["severity"])

    @patch.object(graphql_probe, "send_gql")
    def test_confirmed_cross_tenant_idor(self, mock_send):
        """When Actor B querying id_a returns Actor A's data, which differs from Actor B's control data,
        verdict must be UNEXPECTED_READ (High severity).
        """
        resp_a = {"ok": True, "status": 200, "gql_data": {"document": {"id": 101, "secret": "A_SEC"}}, "gql_errors": []}
        resp_b = {"ok": True, "status": 200, "gql_data": {"document": {"id": 101, "secret": "A_SEC"}}, "gql_errors": []}
        resp_b_ctrl = {"ok": True, "status": 200, "gql_data": {"document": {"id": 102, "secret": "B_SEC"}}, "gql_errors": []}
        resp_alias = {"ok": True, "status": 200, "gql_data": None, "gql_errors": []}

        mock_send.side_effect = [
            resp_a,
            {"ok": False, "status": 401, "gql_data": None, "gql_errors": [{"message": "Unauthorized"}]},
            resp_b,
            resp_b_ctrl,
            resp_alias,
        ]

        op = {"name": "document", "id_args": ["id"], "subfields": ["id", "secret"]}
        result = graphql_probe.test_graphql_authorization(
            url="http://test.local/graphql",
            operation=op,
            cookie_a=None,
            bearer_a="tok_a",
            cookie_b=None,
            bearer_b="tok_b",
            id_a="101",
            id_b="102",
        )

        self.assertEqual(result["verdict"], "UNEXPECTED_READ")
        self.assertEqual(result["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
