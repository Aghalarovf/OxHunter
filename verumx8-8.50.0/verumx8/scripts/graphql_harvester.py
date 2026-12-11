#!/usr/bin/env python3
"""VerumX8 GraphQL Harvester & Schema Recovery Engine.
Recovers GraphQL query and mutation operations when official introspection is disabled:
1. Field Suggestion Leaks ("Did you mean ...?") RFC error parsing.
2. In-depth subfield and argument discovery via validation differentials.
3. Client-side JavaScript bundle query/mutation extraction.
Authorized security testing only.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Ensure scripts directory is in sys.path
_scripts_dir = str(Path(__file__).parent.resolve())
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

ID_ARG_NAMES = {
    "id", "user_id", "userid", "user", "account_id", "accountid", "account",
    "uuid", "guid", "order_id", "orderid", "order", "org_id", "orgid",
    "organization_id", "team_id", "teamid", "project_id", "projectid",
    "tenant_id", "tenantid", "member_id", "memberid", "profile_id", "slug"
}

ELEVATED_FIELD_NAMES = {
    "role", "roles", "isadmin", "is_admin", "admin", "permissions", "scope",
    "scopes", "token", "apikey", "api_key", "secret", "secretkey", "password",
    "passwordhash", "password_hash", "ssn", "creditcard", "credit_card",
    "internalnote", "internal_note", "billing_account", "stripe_customer_id"
}

# High-yield seed words to trigger "Did you mean ...?" across Query root
DEFAULT_QUERY_SEEDS = [
    "user", "users", "account", "accounts", "profile", "profiles", "me", "viewer",
    "order", "orders", "project", "projects", "team", "teams", "tenant", "tenants",
    "org", "organization", "member", "members", "document", "documents", "file", "files",
    "item", "items", "customer", "customers", "invoice", "invoices", "payment", "payments",
    "setting", "settings", "search", "admin", "audit", "role", "roles", "node", "nodes"
]

# Regex patterns to capture suggestions from different GraphQL engine errors
SUGGESTION_PATTERNS = [
    re.compile(r'did you mean\s+([^?]+)\?', re.IGNORECASE),
    re.compile(r'suggestions?:\s*\[([^\]]+)\]', re.IGNORECASE),
    re.compile(r'perhaps you meant\s+([^?]+)\?', re.IGNORECASE),
]

QUOTED_TOKEN_PATTERN = re.compile(r'["\']([A-Za-z0-9_]+)["\']')


def extract_suggestions_from_error(error_message: str) -> list[str]:
    """Extracts field/type/argument names from GraphQL validation error messages.
    Supports Apollo Server, GraphQL-Java, Hasura, Ruby GraphQL, Go gqlgen, etc.
    """
    if not error_message:
        return []

    tokens: list[str] = []
    for pattern in SUGGESTION_PATTERNS:
        match = pattern.search(error_message)
        if match:
            raw_group = match.group(1)
            # Extract quoted words
            quoted = QUOTED_TOKEN_PATTERN.findall(raw_group)
            if quoted:
                for q in quoted:
                    if q and q not in tokens:
                        tokens.append(q)
            else:
                # Fallback: comma/or separated unquoted tokens
                parts = re.split(r'[,;]|\bor\b', raw_group, flags=re.IGNORECASE)
                for p in parts:
                    clean = re.sub(r'[^A-Za-z0-9_]', '', p).strip()
                    if clean and clean not in tokens:
                        tokens.append(clean)
    return tokens


def extract_operations_from_js(content: str) -> list[dict[str, Any]]:
    """Extracts GraphQL query and mutation operations from JavaScript source text or bundles."""
    operations: dict[str, dict[str, Any]] = {}

    # 1. Match full query/mutation blocks: gql`query GetUser($id: ID!) { user(id: $id) { id name } }`
    # or "query GetUser { ... }"
    block_pattern = re.compile(
        r'\b(query|mutation)\s+([A-Za-z0-9_]+)\s*(?:\([^)]*\))?\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}',
        re.IGNORECASE | re.DOTALL,
    )
    for m in block_pattern.finditer(content):
        op_type = m.group(1).lower()
        op_name = m.group(2)
        body = m.group(3)

        # Extract top-level field call inside query block
        field_match = re.search(r'([A-Za-z0-9_]+)\s*(?:\(([^)]*)\))?\s*\{?', body)
        field_name = field_match.group(1) if field_match else op_name
        args_str = field_match.group(2) if field_match and field_match.group(2) else ""

        # Extract argument names
        args_found = [a.split(":")[0].strip() for a in args_str.split(",") if ":" in a]
        id_args = [a for a in args_found if a.lower() in ID_ARG_NAMES]

        # Extract subfields
        subfield_candidates = re.findall(r'\b([A-Za-z0-9_]+)\b', body)
        subfields = [
            s for s in subfield_candidates
            if s.lower() not in {"query", "mutation", op_name.lower(), field_name.lower(), "true", "false", "null", "id"}
        ][:8]
        if "id" not in subfields:
            subfields.insert(0, "id")

        operations[field_name] = {
            "name": field_name,
            "operation_name": op_name,
            "type": op_type,
            "args": args_found,
            "id_args": id_args or (["id"] if "id" in args_str.lower() else []),
            "subfields": subfields,
            "source": "client_js_block",
            "has_sensitive_fields": any(s.lower() in ELEVATED_FIELD_NAMES for s in subfields),
        }

    # 2. Match standalone operation names like operationName: "GetUser"
    op_name_pattern = re.compile(r'operationName["\']?\s*:\s*["\']([A-Za-z0-9_]+)["\']')
    for m in op_name_pattern.finditer(content):
        op_name = m.group(1)
        if op_name not in operations and op_name.lower() not in {"introspectionquery", "schema"}:
            operations[op_name] = {
                "name": op_name,
                "operation_name": op_name,
                "type": "query",
                "args": ["id"],
                "id_args": ["id"],
                "subfields": ["id"],
                "source": "client_js_op_name",
                "has_sensitive_fields": False,
            }

    return list(operations.values())


def harvest_field_suggestions(
    url: str,
    sender_func: Any,
    seeds: list[str] | None = None,
    max_depth: int = 2,
) -> list[dict[str, Any]]:
    """Probes GraphQL endpoint with seed words to trigger suggestion error leaks
    and reconstructs accessible operations with arguments and subfields.
    """
    seeds_to_test = seeds or DEFAULT_QUERY_SEEDS
    discovered_fields: set[str] = set()

    # Step 1: Query non-existent seed fields on Query root
    # Group in batches of 4 to save round-trips: query { probe_seed_a probe_seed_b }
    chunk_size = 4
    for i in range(0, len(seeds_to_test), chunk_size):
        chunk = seeds_to_test[i:i + chunk_size]
        # Query invalid field names based on seeds
        query_parts = [f"chk_{s}: {s}_nonexistent_probe" for s in chunk]
        probe_query = f"query {{ {' '.join(query_parts)} }}"

        resp = sender_func(url, probe_query)
        errs = resp.get("gql_errors") or []
        for err in errs:
            msg = err.get("message", "") if isinstance(err, dict) else str(err)
            suggestions = extract_suggestions_from_error(msg)
            for sug in suggestions:
                if sug and not sug.startswith("__"):
                    discovered_fields.add(sug)

    # If no suggestions leaked from nonexistent probes, probe single letters
    if len(discovered_fields) < 3:
        letter_probes = ["a", "u", "p", "o", "m", "s", "t", "e"]
        query_parts = [f"l_{l}: {l}" for l in letter_probes]
        probe_query = f"query {{ {' '.join(query_parts)} }}"
        resp = sender_func(url, probe_query)
        errs = resp.get("gql_errors") or []
        for err in errs:
            msg = err.get("message", "") if isinstance(err, dict) else str(err)
            for sug in extract_suggestions_from_error(msg):
                if sug and not sug.startswith("__"):
                    discovered_fields.add(sug)

    # Step 2: For each discovered root field, discover subfields and arguments
    operations: list[dict[str, Any]] = []

    for field in sorted(discovered_fields):
        # 2a: Test if field is scalar or object by querying it directly
        test_scalar_q = f"query {{ {field} }}"
        resp_scalar = sender_func(url, test_scalar_q)
        errs_scalar = resp_scalar.get("gql_errors") or []
        scalar_msg = " ".join([e.get("message", "") if isinstance(e, dict) else str(e) for e in errs_scalar])

        subfields: list[str] = ["id"]
        # If error says: "must have a selection of subfields", probe invalid subfield to trigger subfield suggestions
        if "subfield" in scalar_msg.lower() or "selection" in scalar_msg.lower():
            sub_probe_q = f"query {{ {field} {{ __nonexistent_subfield_probe }} }}"
            resp_sub = sender_func(url, sub_probe_q)
            errs_sub = resp_sub.get("gql_errors") or []
            for e in errs_sub:
                msg = e.get("message", "") if isinstance(e, dict) else str(e)
                for s in extract_suggestions_from_error(msg):
                    if s and s not in subfields and not s.startswith("__"):
                        subfields.append(s)

        # 2b: Test arguments by sending invalid argument
        arg_probe_q = f"query {{ {field}(__probe_invalid_arg: 1) {{ id }} }}"
        resp_arg = sender_func(url, arg_probe_q)
        errs_arg = resp_arg.get("gql_errors") or []
        discovered_args: list[str] = []
        for e in errs_arg:
            msg = e.get("message", "") if isinstance(e, dict) else str(e)
            for a in extract_suggestions_from_error(msg):
                if a and a not in discovered_args:
                    discovered_args.append(a)

        id_args = [a for a in discovered_args if a.lower() in ID_ARG_NAMES]
        if not id_args and any("id" in a.lower() for a in discovered_args):
            id_args = [a for a in discovered_args if "id" in a.lower()]

        # If field name itself sounds like single object lookup (user, account, order), default to id
        if not id_args and field.lower() in {"user", "account", "order", "project", "team", "tenant", "member", "document"}:
            id_args = ["id"]
            if "id" not in discovered_args:
                discovered_args.append("id")

        operations.append({
            "name": field,
            "args": discovered_args,
            "id_args": id_args,
            "subfields": subfields[:8],
            "source": "field_suggestions",
            "has_sensitive_fields": any(s.lower() in ELEVATED_FIELD_NAMES for s in subfields),
        })

    return operations


def merge_operations(existing_ops: list[dict[str, Any]], new_ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicates and merges operations catalog by operation name."""
    catalog: dict[str, dict[str, Any]] = {}
    for op in existing_ops:
        catalog[op["name"]] = dict(op)

    for op in new_ops:
        name = op["name"]
        if name not in catalog:
            catalog[name] = dict(op)
        else:
            # Merge args and subfields deterministically
            cur = catalog[name]
            combined_args = list(dict.fromkeys(cur.get("args", []) + op.get("args", [])))
            combined_id_args = list(dict.fromkeys(cur.get("id_args", []) + op.get("id_args", [])))
            combined_sub = list(dict.fromkeys(cur.get("subfields", []) + op.get("subfields", [])))
            cur["args"] = combined_args
            cur["id_args"] = combined_id_args
            cur["subfields"] = combined_sub
            if op.get("has_sensitive_fields"):
                cur["has_sensitive_fields"] = True

    return list(catalog.values())
