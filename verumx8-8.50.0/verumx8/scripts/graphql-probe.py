#!/usr/bin/env python3
"""
GraphQL Schema Introspection, Authorization Boundary & Object-Level Permission Tester for VerumX8.
Authorized testing only. Evaluates cross-tenant data access, field-level exposure, and BFLA.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

# Import helper functions from diff-test.py
diff_test_path = Path(__file__).parent / "diff-test.py"
spec = importlib.util.spec_from_file_location("diff_test", diff_test_path)
diff_test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diff_test)

fetch = diff_test.fetch
is_local_proxy_up = diff_test.is_local_proxy_up
_hosts = diff_test._hosts
_host_ok = diff_test._host_ok
normalize_val = diff_test.normalize_val

try:
    from graphql_harvester import (
        extract_suggestions_from_error,
        extract_operations_from_js,
        harvest_field_suggestions,
        merge_operations,
    )
except ImportError:
    spec_gh = importlib.util.spec_from_file_location("graphql_harvester", Path(__file__).parent / "graphql_harvester.py")
    gh_mod = importlib.util.module_from_spec(spec_gh)
    spec_gh.loader.exec_module(gh_mod)
    extract_suggestions_from_error = gh_mod.extract_suggestions_from_error
    extract_operations_from_js = gh_mod.extract_operations_from_js
    harvest_field_suggestions = gh_mod.harvest_field_suggestions
    merge_operations = gh_mod.merge_operations

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          type {
            name
            kind
            ofType {
              name
              kind
              ofType {
                name
                kind
              }
            }
          }
          defaultValue
        }
        type {
          name
          kind
          ofType {
            name
            kind
            ofType {
              name
              kind
            }
          }
        }
      }
    }
  }
}
"""

COMPACT_INTROSPECTION_QUERY = """
query CompactIntrospect {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      kind
      fields {
        name
        args { name }
      }
    }
  }
}
"""

ID_ARG_NAMES = {
    "id", "user_id", "userid", "user", "account_id", "accountid", "account",
    "uuid", "guid", "order_id", "orderid", "order", "org_id", "orgid",
    "organization_id", "team_id", "teamid", "project_id", "projectid",
    "tenant_id", "tenantid", "member_id", "memberid", "profile_id"
}

ELEVATED_FIELD_NAMES = {
    "role", "roles", "isadmin", "is_admin", "admin", "permissions", "scope",
    "scopes", "token", "apikey", "api_key", "secret", "secretkey", "password",
    "passwordhash", "password_hash", "ssn", "creditcard", "credit_card",
    "internalnote", "internal_note", "billing_account", "stripe_customer_id"
}


def send_gql(
    url: str,
    query: str,
    variables: dict | None = None,
    cookie: str | None = None,
    bearer: str | None = None,
    timeout: int = 15,
    allow: set[str] | None = None,
    proxy: str | None = None,
) -> dict:
    """Send a GraphQL POST request using diff-test fetch engine."""
    payload = {"query": query}
    if variables:
        payload["variables"] = variables
    body = json.dumps(payload).encode("utf-8")
    extra_headers = {
        "Content-Type": "application/json",
        "X-VerumX8-Test": "GraphQL-Probe"
    }
    res = fetch(
        url=url,
        method="POST",
        cookie=cookie,
        bearer=bearer,
        timeout=timeout,
        allow=allow or set(),
        proxy=proxy,
        body=body,
        extra_headers=extra_headers,
    )
    # Parse GraphQL specific data/errors
    gql_data = None
    gql_errors = []
    parsed_json = res.get("parsed_json")
    if not parsed_json and res.get("body"):
        try:
            parsed_json = json.loads(res["body"])
        except Exception:
            pass
    if isinstance(parsed_json, dict):
        gql_data = parsed_json.get("data")
        gql_errors = parsed_json.get("errors") or []
    res["gql_data"] = gql_data
    res["gql_errors"] = gql_errors
    return res


def extract_schema(
    url: str,
    cookie: str | None = None,
    bearer: str | None = None,
    timeout: int = 15,
    allow: set[str] | None = None,
    proxy: str | None = None,
) -> tuple[bool, dict | None, str | None]:
    """Execute Introspection query to extract complete or compact schema."""
    res = send_gql(url, INTROSPECTION_QUERY, cookie=cookie, bearer=bearer, timeout=timeout, allow=allow, proxy=proxy)
    if res.get("ok") and res.get("status") == 200:
        parsed = res.get("parsed_json")
        if isinstance(parsed, dict) and "data" in parsed and parsed["data"] and "__schema" in parsed["data"]:
            return True, parsed["data"]["__schema"], "FULL_INTROSPECTION"

    # Try compact fallback
    res_compact = send_gql(url, COMPACT_INTROSPECTION_QUERY, cookie=cookie, bearer=bearer, timeout=timeout, allow=allow, proxy=proxy)
    if res_compact.get("ok") and res_compact.get("status") == 200:
        parsed = res_compact.get("parsed_json")
        if isinstance(parsed, dict) and "data" in parsed and parsed["data"] and "__schema" in parsed["data"]:
            return True, parsed["data"]["__schema"], "COMPACT_INTROSPECTION"

    return False, None, None


def parse_schema_operations(schema: dict) -> dict[str, list[dict]]:
    """Index Queries and Mutations that accept IDs or expose sensitive fields."""
    types_map = {t["name"]: t for t in schema.get("types", []) if t.get("name")}
    query_type_name = (schema.get("queryType") or {}).get("name", "Query")
    mutation_type_name = (schema.get("mutationType") or {}).get("name", "Mutation")

    queries_found = []
    mutations_found = []

    # Process Queries
    query_type = types_map.get(query_type_name)
    if query_type and "fields" in query_type and query_type["fields"]:
        for f in query_type["fields"]:
            fname = f["name"]
            args = f.get("args") or []
            id_args = [a["name"] for a in args if a["name"].lower() in ID_ARG_NAMES]
            
            # Subfields of return type
            return_type_info = f.get("type", {})
            ret_type_name = return_type_info.get("name")
            if not ret_type_name and return_type_info.get("ofType"):
                ret_type_name = return_type_info["ofType"].get("name")
                if not ret_type_name and return_type_info["ofType"].get("ofType"):
                    ret_type_name = return_type_info["ofType"]["ofType"].get("name")

            subfields = []
            if ret_type_name and ret_type_name in types_map:
                ret_type_obj = types_map[ret_type_name]
                if ret_type_obj.get("fields"):
                    subfields = [sub["name"] for sub in ret_type_obj["fields"][:8]]

            arg_types = {}
            for a in args:
                t_info = a.get("type") or {}
                t_name = t_info.get("name")
                if not t_name and t_info.get("ofType"):
                    t_name = t_info["ofType"].get("name")
                if not t_name and (t_info.get("ofType") or {}).get("ofType"):
                    t_name = t_info["ofType"]["ofType"].get("name")
                if t_name:
                    arg_types[a["name"]] = t_name

            queries_found.append({
                "name": fname,
                "args": [a["name"] for a in args],
                "arg_types": arg_types,
                "id_args": id_args,
                "return_type": ret_type_name,
                "subfields": subfields,
                "has_sensitive_fields": any(s.lower() in ELEVATED_FIELD_NAMES for s in subfields),
            })

    # Process Mutations
    mutation_type = types_map.get(mutation_type_name)
    if mutation_type and "fields" in mutation_type and mutation_type["fields"]:
        for f in mutation_type["fields"]:
            fname = f["name"]
            args = f.get("args") or []
            id_args = [a["name"] for a in args if a["name"].lower() in ID_ARG_NAMES]
            mutations_found.append({
                "name": fname,
                "args": [a["name"] for a in args],
                "id_args": id_args,
            })

    return {
        "queries": queries_found,
        "mutations": mutations_found,
    }


def build_query_string(op: dict, id_val: str | None = None) -> str:
    """Construct executable GraphQL query string."""
    name = op["name"]
    id_args = op.get("id_args") or []
    subfields = op.get("subfields") or []

    # Format fields selection
    fields_clause = ""
    if subfields:
        # Prefer scalar subfields
        fields_clause = " { " + " ".join(subfields[:6]) + " }"
    else:
        # Default fallback
        fields_clause = " { id }"

    # If operation takes an ID argument, pass it
    if id_args and id_val is not None:
        arg_name = id_args[0]
        id_str = str(id_val).strip()
        is_num = id_str.lstrip("-").isdigit()
        arg_types = op.get("arg_types") or {}
        arg_type = arg_types.get(arg_name, "")
        if arg_type in {"Int", "Float"} or (is_num and arg_type != "String"):
            val_repr = id_str
        else:
            val_repr = json.dumps(id_str)
        return f"query {{ {name}({arg_name}: {val_repr}){fields_clause} }}"
    elif not op.get("args"):
        return f"query {{ {name}{fields_clause} }}"
    else:
        # Takes args but none matched ID_ARG_NAMES
        return f"query {{ {name}{fields_clause} }}"


def test_graphql_authorization(
    url: str,
    operation: dict,
    cookie_a: str | None,
    bearer_a: str | None,
    cookie_b: str | None,
    bearer_b: str | None,
    id_a: str | None = None,
    id_b: str | None = None,
    unauth: bool = True,
    timeout: int = 15,
    allow: set[str] | None = None,
    proxy: str | None = None,
) -> dict:
    """Evaluate an operation with Actor A, Actor B, and Unauthenticated sessions."""
    op_name = operation["name"]
    query_a = build_query_string(operation, id_val=id_a)

    # 1. Request with Actor A (Owner baseline)
    res_a = send_gql(url, query_a, cookie=cookie_a, bearer=bearer_a, timeout=timeout, allow=allow, proxy=proxy)

    # 2. Request with Unauthenticated session (Public check)
    res_u = send_gql(url, query_a, cookie=None, bearer=None, timeout=timeout, allow=allow, proxy=proxy) if unauth else None

    # 3. Request with Actor B (Lateral Tenant / Attacker - Horizontal IDOR attempt)
    res_b = send_gql(url, query_a, cookie=cookie_b, bearer=bearer_b, timeout=timeout, allow=allow, proxy=proxy)

    # 3b. Negative control request with Actor B querying Actor B's own ID (Critic Rules 2 & 13)
    res_b_control = None
    if id_b and operation.get("id_args"):
        query_b_control = build_query_string(operation, id_val=id_b)
        res_b_control = send_gql(url, query_b_control, cookie=cookie_b, bearer=bearer_b, timeout=timeout, allow=allow, proxy=proxy)

    # 4. Optional: Alias testing if ID is present
    res_b_alias = None
    if operation.get("id_args") and id_a:
        arg_name = operation["id_args"][0]
        id_str = str(id_a).strip()
        is_num = id_str.lstrip("-").isdigit()
        arg_types = operation.get("arg_types") or {}
        arg_type = arg_types.get(arg_name, "")
        val_repr = id_str if (arg_type in {"Int", "Float"} or (is_num and arg_type != "String")) else json.dumps(id_str)
        alias_query = f"query {{ alias_test: {op_name}({arg_name}: {val_repr}) {{ id }} }}"
        res_b_alias = send_gql(url, alias_query, cookie=cookie_b, bearer=bearer_b, timeout=timeout, allow=allow, proxy=proxy)

    # Analyze responses
    status_a = res_a.get("status", 0)
    status_b = res_b.get("status", 0)
    status_u = res_u.get("status", 0) if res_u else 0

    body_a = res_a.get("body_snippet", "")
    body_b = res_b.get("body_snippet", "")
    body_u = res_u.get("body_snippet", "") if res_u else ""

    verdict = "INCONCLUSIVE"
    severity = None
    notes = []

    data_a = res_a.get("gql_data")
    data_b = res_b.get("gql_data")
    data_u = res_u.get("gql_data") if res_u else None

    errs_a = res_a.get("gql_errors") or []
    errs_b = res_b.get("gql_errors") or []
    errs_u = res_u.get("gql_errors") or [] if res_u else []

    has_err_a = len(errs_a) > 0
    has_err_b = len(errs_b) > 0
    has_err_u = len(errs_u) > 0

    data_present_a = bool(data_a and isinstance(data_a, dict) and any(v is not None for v in data_a.values()))
    data_present_b = bool(data_b and isinstance(data_b, dict) and any(v is not None for v in data_b.values()))
    data_present_u = bool(data_u and isinstance(data_u, dict) and any(v is not None for v in data_u.values()))

    if status_a != 200 or not data_present_a:
        verdict = "QUERY_INACTIVE_OR_ERROR"
        notes.append(f"Owner (Actor A) could not query operation successfully (HTTP {status_a}).")

    elif data_present_a:
        # Check Unauth
        if data_present_u and not has_err_u:
            verdict = "PUBLIC_OR_MISSING_AUTH"
            notes.append("Unauthenticated request successfully retrieved data — query is public or missing auth.")
            severity = "LOW"

        elif has_err_b or not data_present_b:
            verdict = "EXPECTED_DENY"
            notes.append("Properly isolated: Actor B received GraphQL error or null data.")

        elif data_present_b and not has_err_b:
            # Actor B got valid data without errors!
            if operation.get("id_args"):
                data_b_control = res_b_control.get("gql_data") if res_b_control else None
                if res_b_control and data_b_control:
                    if data_b == data_b_control:
                        if data_a == data_b:
                            verdict = "SHARED_OR_CATALOG_DATA"
                            notes.append(
                                "Tenant-Shared or Catalog Data (Critic Rule 13): Resolver returned identical shared data for both Actor A and Actor B IDs. No tenant boundary breach."
                            )
                        else:
                            verdict = "SELF_OBJECT_RETURNED"
                            notes.append(
                                "Self-Object Resolver Trap (Critic Rule 2): Server ignored requested Actor A ID and returned Actor B's own profile/data. Access control intact, no IDOR."
                            )
                    else:
                        verdict = "UNEXPECTED_READ"
                        severity = "HIGH"
                        notes.append(
                            f"CRITICAL: Actor B successfully queried Actor A's object ({id_a}) across tenant boundary and received distinct private data (GraphQL IDOR)!"
                        )
                else:
                    verdict = "UNEXPECTED_READ"
                    severity = "HIGH"
                    notes.append(
                        f"CRITICAL: Actor B queried Actor A's object ({id_a}) and received data without authorization denial (GraphQL IDOR)!"
                    )
            elif operation.get("has_sensitive_fields"):
                verdict = "ELEVATED_FIELD_ACCESSIBLE"
                severity = "MEDIUM"
                notes.append("Medium: Sensitive or elevated fields accessible across tenant boundary.")
            else:
                verdict = "ACCESSIBLE_DATA"
                notes.append("Actor B received data successfully.")

    # Check Alias Bypass
    if res_b_alias and verdict == "EXPECTED_DENY":
        data_alias = res_b_alias.get("gql_data")
        errs_alias = res_b_alias.get("gql_errors") or []
        if data_alias and isinstance(data_alias, dict) and data_alias.get("alias_test") and not errs_alias:
            verdict = "ALIAS_BYPASS_IDOR"
            severity = "CRITICAL"
            notes.append("CRITICAL: Direct ID query was denied, but aliased query bypassed the access control!")

    return {
        "operation": op_name,
        "query": query_a,
        "verdict": verdict,
        "severity": severity,
        "notes": notes,
        "status_a": status_a,
        "status_b": status_b,
        "status_u": status_u,
        "data_present_a": data_present_a,
        "data_present_b": data_present_b,
        "data_present_u": data_present_u,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="GraphQL Schema Introspection & Authorization Boundary Tester")
    parser.add_argument("--url", required=True, help="GraphQL endpoint URL (e.g. https://api.target.com/graphql)")
    parser.add_argument("--cookie-a", help="Cookie string for Actor A (Owner)")
    parser.add_argument("--bearer-a", help="Bearer token for Actor A (Owner)")
    parser.add_argument("--cookie-b", help="Cookie string for Actor B (Attacker / Lateral Tenant)")
    parser.add_argument("--bearer-b", help="Bearer token for Actor B (Attacker / Lateral Tenant)")
    parser.add_argument("--id-a", help="Resource/User ID for Actor A (e.g. 101, usr_alice)")
    parser.add_argument("--id-b", help="Resource/User ID for Actor B (e.g. 102, usr_bob)")
    parser.add_argument("--introspect-only", action="store_true", help="Only run introspection and output discovered operations")
    parser.add_argument("--mutate", action="store_true", help="Enable testing mutations (disabled by default for safety)")
    parser.add_argument("--operations", help="File containing list of custom operation names or queries if introspection disabled")
    parser.add_argument("--js-file", help="Client-side JS bundle to extract GraphQL queries/mutations from")
    parser.add_argument("--no-suggestions", action="store_true", help="Disable error suggestion-based schema recovery")
    parser.add_argument("--timeout", type=int, default=15, help="Request timeout in seconds")
    parser.add_argument("--no-unauth", action="store_true", help="Skip unauthenticated baseline requests")
    parser.add_argument("--allow-host", action="append", default=[], help="Allowed host boundary")
    parser.add_argument("--proxy", help="Proxy URL (defaults to auto-detecting Caido on 127.0.0.1:8080)")
    parser.add_argument("--no-proxy", action="store_true", help="Disable proxy routing")
    parser.add_argument("--output-schema", help="Save discovered schema to JSON file")
    parser.add_argument("--output-json", help="Save detailed test results to JSON file")
    args = parser.parse_args()

    allow = _hosts(os.environ.get("VERUMX8_ALLOW_HOSTS"))
    for h in args.allow_host:
        allow |= _hosts(h)

    # Proxy resolution
    proxy = None
    if not args.no_proxy:
        if args.proxy:
            proxy = args.proxy
        elif os.environ.get("VERUMX8_PROXY"):
            proxy = os.environ.get("VERUMX8_PROXY")
        else:
            parsed_u = urllib.parse.urlparse(args.url)
            is_lh = (parsed_u.hostname or "") in {"127.0.0.1", "localhost", "::1"}
            if not is_lh and is_local_proxy_up("127.0.0.1", 8080):
                proxy = "http://127.0.0.1:8080"

    cookie_a = args.cookie_a or os.environ.get("SESSION_A_COOKIE") or os.environ.get("COOKIE_A")
    bearer_a = args.bearer_a or os.environ.get("TOKEN_A")
    cookie_b = args.cookie_b or os.environ.get("SESSION_B_COOKIE") or os.environ.get("COOKIE_B")
    bearer_b = args.bearer_b or os.environ.get("TOKEN_B")

    if not (cookie_a or bearer_a) or not (cookie_b or bearer_b):
        try:
            watchdog_script = os.path.join(os.path.dirname(__file__), "auth-watchdog.py")
            if os.path.isfile(watchdog_script):
                spec_wd = importlib.util.spec_from_file_location("auth_watchdog", watchdog_script)
                mod_wd = importlib.util.module_from_spec(spec_wd)
                spec_wd.loader.exec_module(mod_wd)
                sec_a = mod_wd.get_actor_session("a")
                bearer_a = bearer_a or sec_a.get("token")
                cookie_a = cookie_a or sec_a.get("cookie")
                sec_b = mod_wd.get_actor_session("b")
                bearer_b = bearer_b or sec_b.get("token")
                cookie_b = cookie_b or sec_b.get("cookie")
        except Exception:
            pass

    sys.stderr.write(f"[*] Probing GraphQL endpoint: {args.url}\n")
    sys.stderr.write(f"[*] Proxy routing: {proxy or 'direct'}\n")

    # Step 1: Introspect Schema
    sys.stderr.write("[*] Attempting schema introspection...\n")
    intro_ok, schema, intro_mode = extract_schema(
        url=args.url,
        cookie=cookie_a,
        bearer=bearer_a,
        timeout=args.timeout,
        allow=allow,
        proxy=proxy,
    )

    operations_to_test = []
    if intro_ok and schema:
        sys.stderr.write(f"\033[92m[+] Introspection enabled ({intro_mode})\033[0m\n")
        if args.output_schema:
            with open(args.output_schema, "w", encoding="utf-8") as f:
                json.dump(schema, f, indent=2)
            sys.stderr.write(f"[+] Schema written to {args.output_schema}\n")

        ops_catalog = parse_schema_operations(schema)
        queries = ops_catalog["queries"]
        mutations = ops_catalog["mutations"]
        sys.stderr.write(f"[*] Discovered: {len(queries)} queries, {len(mutations)} mutations\n")

        # Focus on queries with ID arguments or sensitive fields
        id_queries = [q for q in queries if q.get("id_args")]
        sensitive_queries = [q for q in queries if q.get("has_sensitive_fields") and q not in id_queries]
        other_queries = [q for q in queries if q not in id_queries and q not in sensitive_queries]

        sys.stderr.write(f"[*] Priority IDOR Queries (accepts ID): {len(id_queries)}\n")
        sys.stderr.write(f"[*] Sensitive Field Queries: {len(sensitive_queries)}\n")

        operations_to_test.extend(id_queries)
        operations_to_test.extend(sensitive_queries[:10])  # top 10 sensitive
        operations_to_test.extend(other_queries[:5])      # sample of other queries

        if args.mutate:
            sys.stderr.write(f"[*] Mutate mode enabled: Adding {len(mutations)} mutations\n")
            operations_to_test.extend(mutations)
    else:
        sys.stderr.write("\033[93m[-] Introspection is disabled or restricted on this endpoint.\033[0m\n")

        # 1. Check if user provided manual operations file
        if args.operations and os.path.isfile(args.operations):
            with open(args.operations, "r", encoding="utf-8") as f:
                for line in f:
                    op = line.strip()
                    if op and not op.startswith("#"):
                        operations_to_test.append({"name": op, "args": ["id"], "id_args": ["id"], "subfields": ["id"]})
            sys.stderr.write(f"[*] Loaded {len(operations_to_test)} custom operations from {args.operations}\n")

        # 2. Check if client JS file is specified or available
        js_ops = []
        if getattr(args, "js_file", None) and os.path.isfile(args.js_file):
            sys.stderr.write(f"[*] Extracting GraphQL operations from JS bundle: {args.js_file}...\n")
            with open(args.js_file, "r", encoding="utf-8", errors="replace") as jf:
                js_ops = extract_operations_from_js(jf.read())
            sys.stderr.write(f"[+] Recovered {len(js_ops)} operations from client JS bundle\n")

        # 3. Automatic Field Suggestion Harvesting (Clairvoyance recovery)
        sug_ops = []
        if not getattr(args, "no_suggestions", False):
            sys.stderr.write("[*] Activating Fallback: Probing GraphQL error suggestions (Clairvoyance recovery)...\n")
            def _probe_sender(target_u: str, q: str) -> dict:
                return send_gql(target_u, q, cookie=cookie_a, bearer=bearer_a, timeout=args.timeout, allow=allow, proxy=proxy)

            sug_ops = harvest_field_suggestions(args.url, _probe_sender)
            if sug_ops:
                sys.stderr.write(f"[+] Discovered {len(sug_ops)} operations via GraphQL field suggestion error leaks\n")

        # Merge discovered operations
        recovered = merge_operations(js_ops, sug_ops)
        if recovered:
            sys.stderr.write(f"\033[92m[+] Successfully reconstructed {len(recovered)} operations without introspection!\033[0m\n")
            operations_to_test = merge_operations(operations_to_test, recovered)

    if args.introspect_only:
        print(json.dumps({
            "introspection_enabled": intro_ok,
            "mode": intro_mode or ("FIELD_SUGGESTIONS_RECOVERED" if operations_to_test else "DISABLED"),
            "operations_count": len(operations_to_test),
            "operations": [op["name"] for op in operations_to_test],
            "id_queries": [op["name"] for op in operations_to_test if op.get("id_args")],
        }, indent=2))
        return 0

    if not operations_to_test:
        sys.stderr.write("[-] No testable operations found. Provide --operations <file> or --js-file <bundle.js>.\n")
        return 1

    if not (cookie_b or bearer_b):
        sys.stderr.write("[-] Notice: Session B (--cookie-b / --bearer-b) not provided. Cannot test cross-tenant authorization.\n")
        return 1

    sys.stderr.write(f"\n[*] Starting Cross-Tenant Authorization Testing across {len(operations_to_test)} operations...\n")
    if args.id_a:
        sys.stderr.write(f"[*] Actor A ID = '{args.id_a}'\n")

    test_results = []
    finding_count = 0

    for op in operations_to_test:
        res = test_graphql_authorization(
            url=args.url,
            operation=op,
            cookie_a=cookie_a,
            bearer_a=bearer_a,
            cookie_b=cookie_b,
            bearer_b=bearer_b,
            id_a=args.id_a,
            id_b=args.id_b,
            unauth=not args.no_unauth,
            timeout=args.timeout,
            allow=allow,
            proxy=proxy,
        )
        test_results.append(res)
        v = res["verdict"]
        name = res["operation"]
        if v in {"UNEXPECTED_READ", "ALIAS_BYPASS_IDOR"}:
            finding_count += 1
            sys.stderr.write(f"\033[91m[🚨 {v}]\033[0m Query: {name} (Actor B accessed Actor A data!)\n")
        elif v == "ELEVATED_FIELD_ACCESSIBLE":
            finding_count += 1
            sys.stderr.write(f"\033[93m[⚠️ BFLA]\033[0m Query: {name} (Elevated fields accessible)\n")
        elif v == "PUBLIC_OR_MISSING_AUTH":
            sys.stderr.write(f"\033[93m[⚠️ PUBLIC/NO-AUTH]\033[0m Query: {name}\n")
        elif v == "EXPECTED_DENY":
            sys.stderr.write(f"\033[92m[✅ ISOLATED]\033[0m Query: {name} (Actor B denied)\n")
        else:
            sys.stderr.write(f"\033[90m[-- {v}]\033[0m Query: {name}\n")

    sys.stderr.write(f"\n[+] GraphQL Testing Complete. Tested: {len(test_results)} | Findings: {finding_count}\n")

    output_payload = {
        "target": args.url,
        "operations_tested": len(test_results),
        "findings_count": finding_count,
        "findings": [r for r in test_results if r["verdict"] in {"UNEXPECTED_READ", "ALIAS_BYPASS_IDOR", "ELEVATED_FIELD_ACCESSIBLE"}],
        "results": test_results,
    }

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(output_payload, f, indent=2)
        sys.stderr.write(f"[+] Detailed results saved to {args.output_json}\n")

    # Output JSON summary to stdout
    print(json.dumps(output_payload, indent=2))

    return 0 if finding_count == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
