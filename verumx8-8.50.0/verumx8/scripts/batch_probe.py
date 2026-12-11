#!/usr/bin/env python3
"""
Critic Rule 33 Batch & Array Parameter Permutation Engine for VerumX8.
Authorized security testing only.

Critic Rule 33 Mandate:
"Single-id deny sold as 'no IDOR' while ids[] / comma-list / nodes(ids:) was never tried."

Features:
- Dissects route paths, query parameters, and JSON request bodies to detect object identifiers
- Generates high-yield batch permutations for:
  * Path segments: /items/{id} -> /items/{id},{id_b}, /items?ids[]={id}
  * Query parameters: ?id={id} -> ?id[]={id}, ?ids={id}, ?ids[]={id}, ?id={id}&id={id_b}
  * JSON request bodies: {"id": "{id}"} -> {"ids": ["{id}"]}, {"id": ["{id}"]}, [{"id": "{id}"}]
  * GraphQL batch wrapping: node(id: "{id}") -> nodes(ids: ["{id}"])
- Anti-CSRF dynamic token harvesting & injection preventing false negatives (Critic Rule 7)
- Probes whether lateral tenant (Actor B) can bypass single-resource object-level checks using batch APIs
- Semantic validation comparing Actor B's batch response against Actor A's private baseline data
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import socket
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Ensure scripts directory is in sys.path
_scripts_dir = str(Path(__file__).parent.resolve())
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

try:
    from adaptive_throttle import AdaptiveThrottle, get_default_throttle
except ImportError:
    AdaptiveThrottle = None
    get_default_throttle = None

try:
    from csrf_handler import harvest_csrf_token, inject_csrf
except ImportError:
    harvest_csrf_token = None
    inject_csrf = None

try:
    from diff_test import fetch, normalize_val, check_app_error, VOLATILE_KEYS
except ImportError:
    import importlib.util
    spec = importlib.util.spec_from_file_location("diff_test", Path(__file__).parent / "diff-test.py")
    if spec and spec.loader:
        diff_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(diff_mod)
        fetch = diff_mod.fetch
        normalize_val = diff_mod.normalize_val
        check_app_error = diff_mod.check_app_error
        VOLATILE_KEYS = diff_mod.VOLATILE_KEYS
    else:
        fetch = None
        normalize_val = None
        check_app_error = lambda x: (False, "")
        VOLATILE_KEYS = set()


def is_local_proxy_up(host: str = "127.0.0.1", port: int = 8080) -> bool:
    """Check if local proxy port is actively listening without third-party network egress."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def _permute_dict_body(
    body: dict,
    id_a: str,
    secondary_id: str,
) -> List[Dict[str, Any]]:
    """Recursively generate batch permutations for dictionary bodies."""
    permutations: List[Dict[str, Any]] = []
    str_id_a = str(id_a).strip()

    for k, v in list(body.items()):
        # Convert secondary_id to match original type if int
        typed_secondary = int(secondary_id) if isinstance(v, int) and str(secondary_id).isdigit() else str(secondary_id)

        # 1. Exact value match on string or int ID
        if str(v).strip() == str_id_a:
            clean_k = k.rstrip("[]")
            plural_k = f"{clean_k}s" if not clean_k.endswith("s") else clean_k

            # Permutation B1: Key array wrapping (e.g. {"id": ["101"]})
            b_arr = copy.deepcopy(body)
            b_arr[k] = [v]
            permutations.append({
                "type": "body_key_array_single",
                "body": b_arr,
                "description": f"JSON body array bracket: {k}=[{v}]",
            })

            # Permutation B2: Key array with secondary ID (e.g. {"id": ["101", "102"]})
            b_arr2 = copy.deepcopy(body)
            b_arr2[k] = [v, typed_secondary]
            permutations.append({
                "type": "body_key_array_batch",
                "body": b_arr2,
                "description": f"JSON body array batch: {k}=[{v}, {typed_secondary}]",
            })

            # Permutation B3: Pluralized array key (e.g. {"ids": ["101"]})
            b_plur = copy.deepcopy(body)
            if k in b_plur:
                del b_plur[k]
            b_plur[plural_k] = [v]
            permutations.append({
                "type": "body_plural_array_single",
                "body": b_plur,
                "description": f"JSON body pluralized array: {plural_k}=[{v}]",
            })

            # Permutation B4: Pluralized array key with secondary ID (e.g. {"ids": ["101", "102"]})
            b_plur2 = copy.deepcopy(body)
            if k in b_plur2:
                del b_plur2[k]
            b_plur2[plural_k] = [v, typed_secondary]
            permutations.append({
                "type": "body_plural_array_batch",
                "body": b_plur2,
                "description": f"JSON body pluralized array batch: {plural_k}=[{v}, {typed_secondary}]",
            })

            # Permutation B5: Comma-separated list string (e.g. {"id": "101,102"})
            b_comma = copy.deepcopy(body)
            b_comma[k] = f"{id_a},{secondary_id}"
            permutations.append({
                "type": "body_comma_list",
                "body": b_comma,
                "description": f"JSON body comma list: {k}={id_a},{secondary_id}",
            })

            # Permutation B6: Root list wrapping (e.g. [{"id": "101"}])
            permutations.append({
                "type": "body_root_array_single",
                "body": [copy.deepcopy(body)],
                "description": "JSON body root array wrapping: [{...}]",
            })

            # Permutation B7: Root list with secondary object (e.g. [{"id": "101"}, {"id": "102"}])
            sec_body = copy.deepcopy(body)
            sec_body[k] = typed_secondary
            permutations.append({
                "type": "body_root_array_batch",
                "body": [copy.deepcopy(body), sec_body],
                "description": "JSON body root array batch: [{...}, {...}]",
            })

            # Permutation B8: Nested object wrappers (e.g. {"items": [{"id": 101}]})
            for wrapper in ["items", "batch", "data", "ids"]:
                if wrapper == "ids":
                    wrap_body = {wrapper: [v, typed_secondary]}
                else:
                    wrap_body = {wrapper: [copy.deepcopy(body)]}
                permutations.append({
                    "type": f"body_wrapper_{wrapper}",
                    "body": wrap_body,
                    "description": f"JSON body wrapper: {{{wrapper}: [...]}}",
                })

            # Permutation B9: Root primitive list if body is a simple ID container
            if len(body) <= 2:
                permutations.append({
                    "type": "body_primitive_list",
                    "body": [v, typed_secondary],
                    "description": f"JSON body primitive array: [{v}, {typed_secondary}]",
                })

        # 2. Nested dictionary traversal
        elif isinstance(v, dict):
            nested_perms = _permute_dict_body(v, id_a, secondary_id)
            for np in nested_perms:
                new_b = copy.deepcopy(body)
                new_b[k] = np["body"]
                permutations.append({
                    "type": f"nested_{np['type']}",
                    "body": new_b,
                    "description": f"Nested {k} -> {np['description']}",
                })

    return permutations


def generate_batch_permutations(
    url: str,
    id_a: str,
    id_b: Optional[str] = None,
    method: str = "GET",
    base_body: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    """Generate RFC & framework standard batch/array permutations for an endpoint.
    
    Generates permutations for:
    - Path IDs: /items/{id} -> /items/{id},{id_b}, /items?id={id}, /items?ids[]={id}
    - Query params: ?id={id} -> ?id[]={id}, ?ids={id}, ?ids[]={id}, ?id={id}&id={id_b}
    - JSON bodies: {"id": "{id}"} -> {"ids": ["{id}"]}, {"id": ["{id}"]}, [{"id": "{id}"}]
    - GraphQL queries: node(id: "{id}") -> nodes(ids: ["{id}"])
    """
    permutations: List[Dict[str, Any]] = []
    parsed = urllib.parse.urlparse(url)
    path = parsed.path
    query_str = parsed.query
    secondary_id = id_b or (str(int(id_a) + 1) if id_a.isdigit() else f"{id_a}_alt")

    # 1. Path-based ID permutations (e.g. /api/documents/101)
    path_segments = path.split("/")
    if id_a in path_segments:
        idx = path_segments.index(id_a)
        parent_path = "/".join(path_segments[:idx])
        trailing_path = "/".join(path_segments[idx + 1:])
        trailing = f"/{trailing_path}" if trailing_path else ""

        # Permutation 1A: Comma-separated list in path (e.g. /items/101,102)
        p_comma = f"{parent_path}/{id_a},{secondary_id}{trailing}"
        permutations.append({
            "type": "path_comma_list",
            "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, p_comma, "", query_str, "")),
            "body": base_body,
            "description": f"Comma-separated list in path: {p_comma}",
        })

        # Permutation 1B: Trailing comma in path (e.g. /items/101,)
        p_trail_comma = f"{parent_path}/{id_a},{trailing}"
        permutations.append({
            "type": "path_trailing_comma",
            "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, p_trail_comma, "", query_str, "")),
            "body": base_body,
            "description": f"Trailing comma in path: {p_trail_comma}",
        })

        # Permutation 1C: Convert path resource to parent resource with query params
        # /api/documents/101 -> /api/documents?id=101, /api/documents?ids=101, etc.
        base_parent = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parent_path, "", "", ""))
        for param_key in ["ids", "id", "item_ids", "document_ids", "order_ids", "user_ids"]:
            # ?ids[]=101
            p_arr = f"{param_key}[]={urllib.parse.quote(id_a)}"
            permutations.append({
                "type": f"path_to_query_array_{param_key}",
                "url": f"{base_parent}?{p_arr}" + (f"&{query_str}" if query_str else ""),
                "body": base_body,
                "description": f"Path converted to query array: {param_key}[]={id_a}",
            })
            # ?ids=101,102
            p_comma_q = f"{param_key}={urllib.parse.quote(id_a)},{urllib.parse.quote(secondary_id)}"
            permutations.append({
                "type": f"path_to_query_comma_{param_key}",
                "url": f"{base_parent}?{p_comma_q}" + (f"&{query_str}" if query_str else ""),
                "body": base_body,
                "description": f"Path converted to query comma-list: {param_key}={id_a},{secondary_id}",
            })

    # 2. Query string permutations (e.g. ?id=101 or ?user_id=101)
    if query_str:
        q_params = urllib.parse.parse_qs(query_str, keep_blank_values=True)
        for k, v_list in q_params.items():
            if id_a in v_list:
                clean_k = k.rstrip("[]")

                # Permutation 2A: Array bracket wrapping (key[]=101)
                new_q = copy.deepcopy(q_params)
                new_q[f"{clean_k}[]"] = [id_a]
                if clean_k in new_q:
                    del new_q[clean_k]
                permutations.append({
                    "type": "query_array_bracket",
                    "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", urllib.parse.urlencode(new_q, doseq=True, safe="[]:"), "")),
                    "body": base_body,
                    "description": f"Query array bracket: {clean_k}[]={id_a}",
                })

                # Permutation 2B: Pluralized array parameter (keys[]=101 or ids[]=101)
                plural_k = f"{clean_k}s" if not clean_k.endswith("s") else clean_k
                new_q = copy.deepcopy(q_params)
                new_q[f"{plural_k}[]"] = [id_a]
                if clean_k in new_q:
                    del new_q[clean_k]
                permutations.append({
                    "type": "query_plural_array",
                    "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", urllib.parse.urlencode(new_q, doseq=True, safe="[]:"), "")),
                    "body": base_body,
                    "description": f"Pluralized array query: {plural_k}[]={id_a}",
                })

                # Permutation 2C: Comma-separated query list (id=101,102)
                new_q = copy.deepcopy(q_params)
                new_q[clean_k] = [f"{id_a},{secondary_id}"]
                permutations.append({
                    "type": "query_comma_list",
                    "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", urllib.parse.urlencode(new_q, doseq=True, safe="[]:"), "")),
                    "body": base_body,
                    "description": f"Query comma list: {clean_k}={id_a},{secondary_id}",
                })

                # Permutation 2D: Repeated keys (id=101&id=102)
                new_q = copy.deepcopy(q_params)
                new_q[clean_k] = [id_a, secondary_id]
                permutations.append({
                    "type": "query_repeated_keys",
                    "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", urllib.parse.urlencode(new_q, doseq=True, safe="[]:"), "")),
                    "body": base_body,
                    "description": f"Repeated query keys: {clean_k}={id_a}&{clean_k}={secondary_id}",
                })

                # Permutation 2E: Filter wrapper object (?filter[id]=101)
                for wrapper in ["filter", "where", "query"]:
                    new_q = copy.deepcopy(q_params)
                    new_q[f"{wrapper}[{clean_k}]"] = [id_a]
                    if clean_k in new_q:
                        del new_q[clean_k]
                    permutations.append({
                        "type": f"query_wrapper_{wrapper}",
                        "url": urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", urllib.parse.urlencode(new_q, doseq=True, safe="[]:"), "")),
                        "body": base_body,
                        "description": f"Filter wrapper: {wrapper}[{clean_k}]={id_a}",
                    })

    # 3. JSON Body Permutations (Critic Rule 33)
    if base_body is not None:
        parsed_body = None
        if isinstance(base_body, (dict, list)):
            parsed_body = base_body
        elif isinstance(base_body, str):
            try:
                parsed_body = json.loads(base_body)
            except Exception:
                # String body: check for GraphQL query syntax
                if "node(" in base_body or "id:" in base_body:
                    gql_perm1 = re.sub(r'\bnode\s*\(\s*id\s*:\s*["\']?' + re.escape(id_a) + r'["\']?\s*\)', f'nodes(ids: ["{id_a}"])', base_body)
                    if gql_perm1 != base_body:
                        permutations.append({
                            "type": "graphql_nodes_single",
                            "url": url,
                            "body": gql_perm1,
                            "description": f"GraphQL batch query: nodes(ids: [\"{id_a}\"])",
                        })
                    gql_perm2 = re.sub(r'\bnode\s*\(\s*id\s*:\s*["\']?' + re.escape(id_a) + r'["\']?\s*\)', f'nodes(ids: ["{id_a}", "{secondary_id}"])', base_body)
                    if gql_perm2 != base_body:
                        permutations.append({
                            "type": "graphql_nodes_batch",
                            "url": url,
                            "body": gql_perm2,
                            "description": f"GraphQL batch query: nodes(ids: [\"{id_a}\", \"{secondary_id}\"])",
                        })

        if isinstance(parsed_body, dict):
            body_perms = _permute_dict_body(parsed_body, id_a, secondary_id)
            for bp in body_perms:
                permutations.append({
                    "type": bp["type"],
                    "url": url,
                    "body": bp["body"],
                    "description": bp["description"],
                })

        elif isinstance(parsed_body, list):
            # Array at root: check if id_a is in list
            if id_a in parsed_body or any(str(x) == str(id_a) for x in parsed_body):
                b_list = list(parsed_body) + [secondary_id]
                permutations.append({
                    "type": "body_root_list_extended",
                    "url": url,
                    "body": b_list,
                    "description": f"Root list extended with secondary ID: {b_list}",
                })
            # Or list of objects
            for idx, item in enumerate(parsed_body):
                if isinstance(item, dict):
                    sub_perms = _permute_dict_body(item, id_a, secondary_id)
                    for sp in sub_perms:
                        new_list = copy.deepcopy(parsed_body)
                        new_list[idx] = sp["body"]
                        permutations.append({
                            "type": f"root_list_{sp['type']}",
                            "url": url,
                            "body": new_list,
                            "description": f"List[{idx}] -> {sp['description']}",
                        })

    # Deduplicate permutations by (url, body_json)
    seen = set()
    deduped = []
    base_sig = (url, json.dumps(base_body, sort_keys=True) if base_body is not None else "")
    for p in permutations:
        b_sig = json.dumps(p.get("body"), sort_keys=True) if p.get("body") is not None else ""
        sig = (p["url"], b_sig)
        if sig not in seen and sig != base_sig:
            seen.add(sig)
            deduped.append(p)

    return deduped


def search_witness_in_data(data: Any, target_val: Any) -> bool:
    """Recursively search for target_val (or unique object markers) in structured data."""
    if data is None or target_val is None:
        return False
    str_target = str(target_val).strip()
    if not str_target:
        return False

    if isinstance(data, (str, int, float, bool)):
        return str_target == str(data).strip()

    if isinstance(data, list):
        return any(search_witness_in_data(item, target_val) for item in data)

    if isinstance(data, dict):
        for k, v in data.items():
            if k.lower() in VOLATILE_KEYS:
                continue
            if str_target == str(v).strip():
                return True
            if search_witness_in_data(v, target_val):
                return True

    return False


def test_batch_bypass(
    base_url: str,
    id_a: str,
    id_b: Optional[str] = None,
    cookie_a: Optional[str] = None,
    bearer_a: Optional[str] = None,
    cookie_b: Optional[str] = None,
    bearer_b: Optional[str] = None,
    method: str = "GET",
    body: Optional[Any] = None,
    csrf_token_a: Optional[str] = None,
    csrf_token_b: Optional[str] = None,
    timeout: int = 15,
    allow_hosts: Optional[set[str]] = None,
    proxy: Optional[str] = None,
    throttle: Optional[AdaptiveThrottle] = None,
    custom_permutations: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute Critic Rule 33 fallback probing on an endpoint.
    
    Supports:
    - Path, Query, and JSON Body batch permutations
    - Dynamic Anti-CSRF harvesting & injection for mutating methods (POST/PUT/PATCH)
    - Semantic differential analysis comparing Actor B batch response against Actor A baseline
    """
    allow = allow_hosts or set()
    th = throttle or (get_default_throttle() if get_default_throttle else None)

    # Encode base body
    base_body_bytes: bytes | None = None
    if body is not None:
        if isinstance(body, (dict, list)):
            base_body_bytes = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            base_body_bytes = body.encode("utf-8")
        elif isinstance(body, bytes):
            base_body_bytes = body

    # Prepare Anti-CSRF headers for mutating methods (POST, PUT, PATCH, DELETE)
    headers_a: dict[str, str] = {}
    headers_b: dict[str, str] = {}
    is_mutating = method.upper() in {"POST", "PUT", "PATCH", "DELETE"}

    if is_mutating:
        # 1. Resolve CSRF for Actor A
        csrf_a = csrf_token_a
        if not csrf_a and harvest_csrf_token:
            try:
                c_res_a = harvest_csrf_token(base_url, cookie=cookie_a, bearer=bearer_a, proxy=proxy, timeout=timeout, throttle=th)
                if c_res_a.get("csrf_token"):
                    csrf_a = c_res_a["csrf_token"]
            except Exception:
                pass
        if csrf_a and inject_csrf:
            inject_csrf(headers_a, {}, csrf_a)
        elif csrf_a:
            headers_a["X-CSRF-Token"] = csrf_a

        # 2. Resolve CSRF for Actor B
        csrf_b = csrf_token_b
        if not csrf_b and harvest_csrf_token:
            try:
                c_res_b = harvest_csrf_token(base_url, cookie=cookie_b, bearer=bearer_b, proxy=proxy, timeout=timeout, throttle=th)
                if c_res_b.get("csrf_token"):
                    csrf_b = c_res_b["csrf_token"]
            except Exception:
                pass
        if csrf_b and inject_csrf:
            inject_csrf(headers_b, {}, csrf_b)
        elif csrf_b:
            headers_b["X-CSRF-Token"] = csrf_b

    # 1. Establish Actor A baseline on target object
    res_a = fetch(
        base_url,
        method=method,
        cookie=cookie_a,
        bearer=bearer_a,
        timeout=timeout,
        allow=allow,
        proxy=proxy,
        throttle=th,
        body=base_body_bytes,
        extra_headers=headers_a or None,
    )

    if not res_a.get("ok") or res_a.get("status") != 200:
        # Check if rejected by CSRF
        err_snippet = str(res_a.get("body_snippet", "")).lower()
        if res_a.get("status") in {401, 403} and "csrf" in err_snippet:
            return {
                "survives": False,
                "verdict": "BLOCKED_CSRF_REJECTED",
                "message": f"Actor A baseline rejected by CSRF protection (HTTP {res_a.get('status')}). Pass valid CSRF token.",
                "actor_a_status": res_a.get("status"),
            }
        return {
            "survives": False,
            "verdict": "ACTOR_A_FAILED_BASELINE",
            "message": f"Actor A baseline failed (HTTP {res_a.get('status')}).",
            "actor_a_status": res_a.get("status"),
        }

    data_a = res_a.get("parsed_json")
    hash_a = res_a.get("norm_sha256") or res_a.get("sha256")

    # 2. Check Actor B single-ID response
    res_b_single = fetch(
        base_url,
        method=method,
        cookie=cookie_b,
        bearer=bearer_b,
        timeout=timeout,
        allow=allow,
        proxy=proxy,
        throttle=th,
        body=base_body_bytes,
        extra_headers=headers_b or None,
    )
    status_b_single = res_b_single.get("status")

    # If single-ID already leaks data, that is normal direct IDOR (handled by auth-matrix / diff-test)
    if status_b_single == 200 and not res_b_single.get("is_app_error"):
        hash_b = res_b_single.get("norm_sha256") or res_b_single.get("sha256")
        if hash_b == hash_a:
            return {
                "survives": False,
                "verdict": "DIRECT_IDOR_ALREADY_EXISTS",
                "message": "Single ID is already accessible by Actor B (no batch bypass needed).",
            }

    # Warn if Actor B was denied by CSRF rather than authorization
    if status_b_single in {401, 403}:
        err_b_snippet = str(res_b_single.get("body_snippet", "")).lower()
        if "csrf" in err_b_snippet and not headers_b:
            sys.stderr.write("[!] Warning: Actor B request was rejected by CSRF. Pass --csrf-token-b to prevent false negatives.\n")

    # 3. Generate Critic Rule 33 permutations
    perms = custom_permutations or generate_batch_permutations(
        url=base_url,
        id_a=id_a,
        id_b=id_b,
        method=method,
        base_body=body,
    )

    if not perms:
        return {
            "survives": False,
            "verdict": "NO_PERMUTATIONS_POSSIBLE",
            "message": f"Could not extract candidate ID '{id_a}' from URL or body for batch wrapping.",
        }

    sys.stderr.write(f"[*] Critic Rule 33: Probing {len(perms)} batch/array permutations for Actor B...\n")

    tested_perms = []
    winning_perm = None

    for p in perms:
        perm_url = p["url"]
        perm_desc = p["description"]
        perm_body = p.get("body")

        # Encode permutation body
        perm_body_bytes = None
        if perm_body is not None:
            if isinstance(perm_body, (dict, list)):
                perm_body_bytes = json.dumps(perm_body).encode("utf-8")
            elif isinstance(perm_body, str):
                perm_body_bytes = perm_body.encode("utf-8")
            elif isinstance(perm_body, bytes):
                perm_body_bytes = perm_body
        else:
            perm_body_bytes = base_body_bytes

        res_perm = fetch(
            perm_url,
            method=method,
            cookie=cookie_b,
            bearer=bearer_b,
            timeout=timeout,
            allow=allow,
            proxy=proxy,
            throttle=th,
            body=perm_body_bytes,
            extra_headers=headers_b or None,
        )

        p_status = res_perm.get("status", 0)
        p_data = res_perm.get("parsed_json")
        p_is_error = res_perm.get("is_app_error", False)
        p_len = res_perm.get("len", 0)

        tested_perms.append({
            "type": p["type"],
            "url": perm_url,
            "has_custom_body": p.get("body") is not None,
            "status": p_status,
            "len": p_len,
            "is_error": p_is_error,
        })

        # Check for successful bypass
        if p_status in {200, 201, 204} and not p_is_error:
            witness_found = False
            if p_data is not None:
                # 1. Check if id_a is reflected in list of objects
                witness_found = search_witness_in_data(p_data, id_a)
                # 2. Check if normalized hashes match directly
                if not witness_found and res_perm.get("norm_sha256") == hash_a:
                    witness_found = True
            elif res_perm.get("body_snippet") and str(id_a) in str(res_perm.get("body_snippet")):
                witness_found = True

            if witness_found:
                winning_perm = {
                    "permutation": p,
                    "response": res_perm,
                    "witness_found": True,
                }
                sys.stderr.write(f"\033[91m[🚨 CRITIC RULE 33 BYPASS]\033[0m {perm_desc} -> Leaked Actor A object with HTTP {p_status}!\n")
                break

    if winning_perm:
        return {
            "survives": True,
            "verdict": "BATCH_IDOR_CONFIRMED",
            "critic_rule": "Critic Rule 33: Single-ID deny bypassed via batch/array syntax",
            "winning_permutation": winning_perm["permutation"],
            "leaked_data_snippet": str(winning_perm["response"].get("body_snippet")),
            "tested_permutations_count": len(tested_perms),
            "permutations_tested": tested_perms,
        }

    return {
        "survives": False,
        "verdict": "EXPECTED_DENY_CRITIC_33_VERIFIED",
        "critic_rule": "Critic Rule 33 verified: All batch & array syntax permutations properly denied",
        "tested_permutations_count": len(tested_perms),
        "permutations_tested": tested_perms,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Critic Rule 33 Batch & Array Parameter Permutation Probe")
    parser.add_argument("--url", required=True, help="Target URL (e.g. /api/items/101 or /api/items/batch)")
    parser.add_argument("--id-a", required=True, help="Resource ID belonging to Actor A (e.g. 101)")
    parser.add_argument("--id-b", help="Resource ID belonging to Actor B (e.g. 102)")
    parser.add_argument("--method", default="GET", help="HTTP Method (GET, POST, PUT, PATCH, DELETE)")
    parser.add_argument("--body", help="Custom JSON body string or path to JSON file")
    parser.add_argument("--cookie-a", help="Cookie for Actor A")
    parser.add_argument("--bearer-a", help="Bearer for Actor A")
    parser.add_argument("--cookie-b", help="Cookie for Actor B")
    parser.add_argument("--bearer-b", help="Bearer for Actor B")
    parser.add_argument("--csrf-token-a", help="Anti-CSRF token for Actor A")
    parser.add_argument("--csrf-token-b", help="Anti-CSRF token for Actor B")
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--proxy", help="HTTP Proxy")
    parser.add_argument("--no-throttle", action="store_true", help="Disable adaptive rate throttling")
    parser.add_argument("--rpm", type=int, default=0, help="RPM limit")
    parser.add_argument("--output", help="Save structured JSON results to file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON to stdout")
    args = parser.parse_args()

    # Parse body if provided
    base_body = None
    if args.body:
        body_str = args.body
        if os.path.isfile(body_str):
            try:
                body_str = Path(body_str).read_text(encoding="utf-8", errors="replace")
            except Exception as e:
                sys.stderr.write(f"Warning: could not read body file {args.body}: {e}\n")
        try:
            base_body = json.loads(body_str)
        except Exception:
            base_body = body_str

    # Resolve from auth-watchdog if missing
    cookie_a = args.cookie_a or os.environ.get("COOKIE_A")
    bearer_a = args.bearer_a or os.environ.get("TOKEN_A")
    cookie_b = args.cookie_b or os.environ.get("COOKIE_B")
    bearer_b = args.bearer_b or os.environ.get("TOKEN_B")

    if not cookie_a and not bearer_a:
        try:
            watchdog_script = os.path.join(os.path.dirname(__file__), "auth-watchdog.py")
            if os.path.isfile(watchdog_script):
                import importlib.util
                spec = importlib.util.spec_from_file_location("auth_watchdog", watchdog_script)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    sec_a = mod.get_actor_session("a")
                    bearer_a = sec_a.get("token") or bearer_a
                    cookie_a = sec_a.get("cookie") or cookie_a
                    sec_b = mod.get_actor_session("b")
                    bearer_b = sec_b.get("token") or bearer_b
                    cookie_b = sec_b.get("cookie") or cookie_b
        except Exception:
            pass

    # Proxy resolution: bypass localhost from auto-proxy
    proxy = args.proxy or os.environ.get("VERUMX8_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    if not proxy and is_local_proxy_up():
        parsed_target = urllib.parse.urlparse(args.url)
        if parsed_target.hostname not in {"127.0.0.1", "localhost", "::1"}:
            proxy = "http://127.0.0.1:8080"

    th = None
    if not args.no_throttle and AdaptiveThrottle:
        th = AdaptiveThrottle(rpm_limit=args.rpm) if args.rpm > 0 else (get_default_throttle() if get_default_throttle else None)

    result = test_batch_bypass(
        base_url=args.url,
        id_a=args.id_a,
        id_b=args.id_b,
        cookie_a=cookie_a,
        bearer_a=bearer_a,
        cookie_b=cookie_b,
        bearer_b=bearer_b,
        method=args.method,
        body=base_body,
        csrf_token_a=args.csrf_token_a,
        csrf_token_b=args.csrf_token_b,
        timeout=args.timeout,
        proxy=proxy,
        throttle=th,
    )

    print(json.dumps(result, indent=2))
    if args.output:
        try:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(result, indent=2), encoding="utf-8")
            sys.stderr.write(f"[+] Results saved to {args.output}\n")
        except Exception as e:
            sys.stderr.write(f"Warning: could not write to {args.output}: {e}\n")

    return 0 if not result.get("survives") else 100


if __name__ == "__main__":
    sys.exit(main())
