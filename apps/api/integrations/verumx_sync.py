from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.config import get_settings
from core.security import slugify
from orchestrator.events import event_bus

DOMAIN_RE = re.compile(r"(?:\*\.)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d+)?")
URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+")
BOUNTY_RE = re.compile(r"\$[\d,]+(?:\s*[-–]\s*\$[\d,]+)?")
GQL_FIELD_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\([^)]*\))?\s*:\s*([^\n]+)", re.MULTILINE)


@dataclass
class VerumXIngestResult:
    slug: str
    name: str
    platform: str
    target_url: str
    in_scope: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    endpoints: List[Dict[str, str]] = field(default_factory=list)
    bounty_summary: str = ""
    rules_summary: str = ""
    raw_char_count: int = 0
    workspace_path: str = ""
    conflicts: List[str] = field(default_factory=list)
    files_written: List[str] = field(default_factory=list)


class VerumXSyncer:
    """Multi-source ingest parser and native VerumX8 engagements/<slug>/ file syncer."""

    def __init__(self, base_dir: Optional[Path] = None) -> None:
        self._base_dir = base_dir

    @property
    def base_dir(self) -> Path:
        root = self._base_dir or get_settings().engagements_path
        root.mkdir(parents=True, exist_ok=True)
        return root

    @staticmethod
    def detect_platform(raw_content: str, explicit_source: str = "auto") -> str:
        if explicit_source and explicit_source != "auto":
            return explicit_source.lower()
        low = (raw_content or "").lower()
        if "hackerone" in low or "h1-" in low or "bounty table" in low:
            return "hackerone"
        if "bugcrowd" in low or "vrt" in low or "p1 - critical" in low:
            return "bugcrowd"
        if "intigriti" in low or "tier 1" in low or "intigriti.com" in low:
            return "intigriti"
        return "custom"

    @staticmethod
    def _clean_asset(token: str) -> str:
        raw = token.strip()
        if not raw:
            return ""
        if "://" in raw:
            parsed = urlparse(raw)
            host = (parsed.netloc or "").strip().lower().strip(".,;:*`'\"()[]")
            if not host or not any(c.isalnum() for c in host):
                return ""
            return host
        val = raw.strip(".,;:*`'\"()[]")
        if raw.startswith("*."):
            val = "*." + val.lstrip("*.")
        val = val.split("/")[0].lower()
        stripped = val.lstrip("*.")
        if not stripped or stripped in {".", ".."} or not any(c.isalnum() for c in stripped):
            return ""
        return val

    def parse_program_dump(self, raw_content: str) -> Tuple[List[str], List[str], str, str]:
        """Parse HackerOne / Bugcrowd / Intigriti program dumps into in-scope, out-of-scope, bounty, rules."""
        in_scope: List[str] = []
        out_of_scope: List[str] = []
        rules_lines: List[str] = []
        bounty_lines: List[str] = []

        section = "general"
        for raw_line in (raw_content or "").splitlines():
            line = raw_line.strip()
            low = line.lower()
            if not line:
                continue

            if any(h in low for h in ("out of scope", "out-of-scope", "excluded", "ineligible")):
                section = "out"
                continue
            if any(h in low for h in ("in scope", "in-scope", "eligible assets", "target scope", "assets")):
                section = "in"
                continue
            if any(h in low for h in ("program rules", "rules of engagement", "safe harbor", "disclosure policy", "restrictions")):
                section = "rules"
                rules_lines.append(line)
                continue
            if any(h in low for h in ("reward", "bounty", "payout", "severity")):
                if section != "out":
                    bounty_lines.append(line)

            if BOUNTY_RE.search(line) and line not in bounty_lines:
                bounty_lines.append(line)

            # Extract URLs and domains
            found_assets: List[str] = []
            for u in URL_RE.findall(line):
                asset = self._clean_asset(u)
                if asset:
                    found_assets.append(asset)
            for d in DOMAIN_RE.findall(line):
                asset = self._clean_asset(d)
                if asset and asset not in found_assets:
                    found_assets.append(asset)

            if section == "out":
                for a in found_assets:
                    if a not in out_of_scope:
                        out_of_scope.append(a)
            elif section == "rules":
                rules_lines.append(line)
            else:
                for a in found_assets:
                    if a not in in_scope:
                        in_scope.append(a)

        return (
            in_scope,
            out_of_scope,
            "\n".join(bounty_lines[:20]),
            "\n".join(rules_lines[:30]),
        )

    @staticmethod
    def parse_har(har_data: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, str]]]:
        hosts: List[str] = []
        endpoints: List[Dict[str, str]] = []
        seen_ep = set()
        entries = (har_data or {}).get("log", {}).get("entries", [])
        for entry in entries:
            req = entry.get("request", {})
            url = req.get("url", "")
            method = (req.get("method") or "GET").upper()
            if not url:
                continue
            parsed = urlparse(url)
            if parsed.netloc and parsed.netloc.lower() not in hosts:
                hosts.append(parsed.netloc.lower())
            key = (method, parsed.path or "/")
            if key not in seen_ep:
                seen_ep.add(key)
                endpoints.append({"method": method, "path": parsed.path or "/", "source": "har"})
        return hosts, endpoints

    @staticmethod
    def parse_openapi(spec: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, str]]]:
        hosts: List[str] = []
        endpoints: List[Dict[str, str]] = []
        for server in (spec or {}).get("servers", []):
            url = server.get("url", "") if isinstance(server, dict) else ""
            if url:
                parsed = urlparse(url)
                if parsed.netloc and parsed.netloc.lower() not in hosts:
                    hosts.append(parsed.netloc.lower())
        if isinstance((spec or {}).get("host"), str) and spec["host"]:
            hosts.append(spec["host"].lower())

        paths = (spec or {}).get("paths", {})
        if isinstance(paths, dict):
            for path, methods in paths.items():
                if not isinstance(methods, dict):
                    continue
                for method in methods.keys():
                    m_up = method.upper()
                    if m_up in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                        endpoints.append({"method": m_up, "path": path, "source": "openapi"})
        return hosts, endpoints

    @staticmethod
    def parse_graphql(schema_text: str) -> List[Dict[str, str]]:
        endpoints: List[Dict[str, str]] = []
        if not schema_text:
            return endpoints
        # Support either SDL text or introspection JSON string
        stripped = schema_text.strip()
        if stripped.startswith("{"):
            try:
                data = json.loads(stripped)
                types = data.get("data", data).get("__schema", {}).get("types", [])
                for t in types:
                    tname = t.get("name", "")
                    if tname in {"Query", "Mutation", "Subscription"}:
                        for f in t.get("fields") or []:
                            fname = f.get("name")
                            if fname:
                                endpoints.append(
                                    {"method": "POST", "path": f"/graphql#{tname}.{fname}", "source": "graphql"}
                                )
                return endpoints
            except Exception:
                pass

        current_block = ""
        for line in stripped.splitlines():
            s = line.strip()
            if s.startswith("type Query"):
                current_block = "Query"
                continue
            if s.startswith("type Mutation"):
                current_block = "Mutation"
                continue
            if s.startswith("type Subscription"):
                current_block = "Subscription"
                continue
            if s.startswith("}"):
                current_block = ""
                continue
            if current_block:
                m = GQL_FIELD_RE.match(s)
                if m:
                    endpoints.append(
                        {"method": "POST", "path": f"/graphql#{current_block}.{m.group(1)}", "source": "graphql"}
                    )
        return endpoints

    def ingest_and_write(
        self,
        name: Optional[str] = None,
        slug: Optional[str] = None,
        source_type: str = "auto",
        raw_content: str = "",
        domains: Optional[List[str]] = None,
        har_data: Optional[Dict[str, Any]] = None,
        openapi_spec: Optional[Dict[str, Any]] = None,
        graphql_schema: Optional[str] = None,
        authorized_test_accounts: Optional[List[str]] = None,
    ) -> VerumXIngestResult:
        platform = self.detect_platform(raw_content, source_type)
        in_scope, out_of_scope, bounty_summary, rules_summary = self.parse_program_dump(raw_content)
        endpoints: List[Dict[str, str]] = []

        for d in domains or []:
            cleaned = self._clean_asset(d)
            if cleaned and cleaned not in in_scope:
                in_scope.append(cleaned)

        if har_data:
            har_hosts, har_eps = self.parse_har(har_data)
            for h in har_hosts:
                if h not in in_scope:
                    in_scope.append(h)
            endpoints.extend(har_eps)

        if openapi_spec:
            oa_hosts, oa_eps = self.parse_openapi(openapi_spec)
            for h in oa_hosts:
                if h not in in_scope:
                    in_scope.append(h)
            endpoints.extend(oa_eps)

        if graphql_schema:
            endpoints.extend(self.parse_graphql(graphql_schema))

        conflicts = [a for a in in_scope if a in out_of_scope]
        primary_host = in_scope[0].lstrip("*.") if in_scope else "target.local"
        target_url = f"https://{primary_host}" if not primary_host.startswith("http") else primary_host
        derived_name = name or (openapi_spec or {}).get("info", {}).get("title") or primary_host
        derived_slug = slugify(slug or derived_name)

        workspace = self.base_dir / derived_slug
        files_written = self.create_engagement_workspace(
            workspace=workspace,
            slug=derived_slug,
            name=derived_name,
            platform=platform,
            target_url=target_url,
            raw_content=raw_content,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            bounty_summary=bounty_summary,
            rules_summary=rules_summary,
            endpoints=endpoints,
            authorized_test_accounts=authorized_test_accounts or [],
            conflicts=conflicts,
        )

        return VerumXIngestResult(
            slug=derived_slug,
            name=derived_name,
            platform=platform,
            target_url=target_url,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            endpoints=endpoints,
            bounty_summary=bounty_summary,
            rules_summary=rules_summary,
            raw_char_count=len(raw_content or ""),
            workspace_path=str(workspace),
            conflicts=conflicts,
            files_written=files_written,
        )

    def create_engagement_workspace(
        self,
        workspace: Path,
        slug: str,
        name: str,
        platform: str,
        target_url: str,
        raw_content: str,
        in_scope: List[str],
        out_of_scope: List[str],
        bounty_summary: str,
        rules_summary: str,
        endpoints: List[Dict[str, str]],
        authorized_test_accounts: List[str],
        conflicts: List[str],
    ) -> List[str]:
        """Materialize native VerumX8 engagement skeleton files on disk."""
        (workspace / "raw").mkdir(parents=True, exist_ok=True)
        (workspace / "evidence").mkdir(parents=True, exist_ok=True)
        (workspace / "REPORTS").mkdir(parents=True, exist_ok=True)

        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        files: Dict[str, str] = {
            f"raw/ingest-{ts}.txt": raw_content or f"operator-target: {target_url}\n",
            "PROGRAM.md": f"# {name}\n\n- Slug: `{slug}`\n- Platform: `{platform}`\n- Primary Target: `{target_url}`\n",
            "BOUNTY.md": f"# Bounty Summary\n\n{bounty_summary or 'Not specified in ingest.'}\n",
            "SCOPE.in.md": "# In-Scope Assets\n\n" + ("\n".join(f"- `{a}`" for a in in_scope) or "- (none)") + "\n",
            "SCOPE.out.md": "# Out-of-Scope Assets\n\n" + ("\n".join(f"- `{a}`" for a in out_of_scope) or "- (none)") + "\n",
            "RULES.md": f"# Program Rules & Guardrails\n\n{rules_summary or 'Standard OxHunter anti-DoS and identity-firewall guardrails active.'}\n",
            "ASSETS.md": "# Assets\n\n" + ("\n".join(f"- {a}" for a in in_scope) or "") + "\n",
            "AUTH.md": self._build_auth_md(authorized_test_accounts),
            "OOB.md": "provider:\nurl:\ndns:\nnotes: empty until operator configures OOB callback locator\n",
            "INTEL.md": "# Intelligence\n",
            "HISTORY.md": "# Prior History\n",
            "PRODUCT.md": f"# Product Model — {name}\n\n- Actors: unauth, userA (Alice), userB (Bob)\n",
            "PARSE-LOG.md": (
                f"# Ingest Parse Receipt\n\n"
                f"- Timestamp: {ts}\n"
                f"- Raw characters: {len(raw_content or '')}\n"
                f"- In-scope count: {len(in_scope)}\n"
                f"- Out-of-scope count: {len(out_of_scope)}\n"
                f"- Endpoints extracted: {len(endpoints)}\n"
                f"- Conflicts: {', '.join(conflicts) if conflicts else 'none'}\n"
            ),
            "SESSION.md": (
                f"HOST=oxhunter-control-plane\n"
                f"BRAIN=oxhunter-hybrid-router\n"
                f"ENGAGEMENT={slug}\n"
                f"STEP=STEP_1\n"
                f"NEXT1={endpoints[0]['path'] if endpoints else '/'}\n"
            ),
            "JOURNAL.md": f"# Journal\n\n- [{ts}] Ingested {len(in_scope)} in-scope assets and {len(endpoints)} endpoints.\n",
            "GRAPH.md": "# Attack Surface Graph\n",
            "COVERAGE.md": self._build_coverage_md(endpoints),
            "TAINT.md": "# Taint & Leaked Field Tracker\n",
            "QUEUE.md": "# Hunt Queue\n",
            "MATRIX.md": self._build_matrix_md(endpoints),
            "HYPOTHESES.md": "# Hypotheses\n",
            "CRITIQUES.md": "# Critiques\n",
            "FINDINGS.md": "# Verified Findings\n",
            "BLOCKED.md": "# Blocked Items\n",
            "hunt-state.json": json.dumps(
                {
                    "slug": slug,
                    "step": "STEP_1",
                    "updated_at": ts,
                    "in_scope": in_scope,
                    "endpoints": endpoints,
                    "harvested_ids": [],
                },
                indent=2,
            ) + "\n",
            "evidence/observations.jsonl": "",
            "REPORTS/.keep": "",
        }

        written: List[str] = []
        for rel_path, content in files.items():
            full_path = workspace / rel_path
            full_path.parent.mkdir(parents=True, exist_ok=True)
            if rel_path == "evidence/observations.jsonl" and full_path.exists():
                continue
            full_path.write_text(content, encoding="utf-8")
            written.append(rel_path)
        return written

    @staticmethod
    def _build_auth_md(authorized_test_accounts: List[str]) -> str:
        lines = ["actors:"]
        if authorized_test_accounts:
            for idx, acc in enumerate(authorized_test_accounts):
                role = "actor_a" if idx == 0 else ("actor_b" if idx == 1 else f"actor_{idx + 1}")
                lines.append(f"  - role: {role}")
                lines.append(f"    account: {acc}")
                lines.append(f"    session_ref: env://OXHUNTER_{role.upper()}_SESSION")
        else:
            lines.append("  []")
            lines.append("missing:")
            lines.append("  - authorized test accounts (Actor A / Actor B)")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _build_coverage_md(endpoints: List[Dict[str, str]]) -> str:
        lines = [
            "# id | node | status | reason | feeds",
            "# status: discovered | enumerated | shape-missing | touched | deep | parked-reason | blocked-prereq | out-of-scope | unknown",
            f"mapped: {len(endpoints)}",
            "deep: 0",
            f"unknown: {len(endpoints)}",
            "",
        ]
        for idx, ep in enumerate(endpoints, start=1):
            node = f"{ep.get('method', 'GET')} {ep.get('path', '/')}"
            src = ep.get("source", "ingest")
            lines.append(f"C{idx:03d} | {node} | discovered | initial ingest | {src}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _build_matrix_md(endpoints: List[Dict[str, str]]) -> str:
        lines = [
            "# actor x object (+ property columns when extra fields appear)",
            "# cells: untested | expected-allow | expected-deny | unexpected-read | unexpected-write | chained | blocked-prereq | out-of-scope",
            "actors: [unauth, userA, userB, stale]",
        ]
        if not endpoints:
            lines.append("objects: []")
        else:
            lines.append("objects:")
            for ep in endpoints[:25]:
                path = ep.get("path", "/")
                lines.append(f"  - {path} | unauth:untested | userA:untested | userB:untested | stale:untested")
        return "\n".join(lines) + "\n"

    # ---------- Parsers for live workspace sync ----------

    @staticmethod
    def parse_coverage_file(workspace: Path) -> Dict[str, Any]:
        cov_file = workspace / "COVERAGE.md"
        rows: List[Dict[str, str]] = []
        mapped = 0
        deep = 0
        unknown = 0
        if not cov_file.exists():
            return {"mapped": 0, "deep": 0, "unknown": 0, "rows": []}

        for raw in cov_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("mapped:"):
                try:
                    mapped = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
                continue
            if line.startswith("deep:"):
                try:
                    deep = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
                continue
            if line.startswith("unknown:"):
                try:
                    unknown = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
                continue
            if "|" in line:
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 3:
                    row = {
                        "id": parts[0],
                        "node": parts[1],
                        "status": parts[2],
                        "reason": parts[3] if len(parts) > 3 else "",
                        "feeds": parts[4] if len(parts) > 4 else "",
                    }
                    rows.append(row)

        if rows:
            mapped = len(rows)
            deep = sum(1 for r in rows if r["status"].lower() == "deep")
            unknown = sum(1 for r in rows if r["status"].lower() in {"unknown", "discovered", "enumerated", "touched"})

        return {"mapped": mapped, "deep": deep, "unknown": unknown, "rows": rows}

    @staticmethod
    def parse_matrix_file(workspace: Path) -> Dict[str, Any]:
        mat_file = workspace / "MATRIX.md"
        actors = ["unauth", "userA", "userB", "stale"]
        rows: List[Dict[str, Any]] = []
        if not mat_file.exists():
            return {"actors": actors, "rows": rows}

        for raw in mat_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("actors:"):
                inner = line.split(":", 1)[1].strip().strip("[]")
                parsed_actors = [a.strip() for a in inner.split(",") if a.strip()]
                if parsed_actors:
                    actors = parsed_actors
                continue
            if line.startswith("- ") and "|" in line:
                parts = [p.strip() for p in line[2:].split("|")]
                obj_path = parts[0]
                cells: Dict[str, str] = {}
                for cell in parts[1:]:
                    if ":" in cell:
                        k, v = cell.split(":", 1)
                        cells[k.strip()] = v.strip()
                rows.append({"object": obj_path, "cells": cells})

        return {"actors": actors, "rows": rows}

    @staticmethod
    def parse_observations_file(workspace: Path) -> List[Dict[str, Any]]:
        obs_file = workspace / "evidence" / "observations.jsonl"
        items: List[Dict[str, Any]] = []
        if not obs_file.exists():
            return items
        for line in obs_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return items

    @staticmethod
    def parse_hunt_state(workspace: Path) -> Dict[str, Any]:
        hs_file = workspace / "hunt-state.json"
        if not hs_file.exists():
            return {}
        try:
            return json.loads(hs_file.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return {}

    def sync_workspace_snapshot(self, workspace: Path) -> Dict[str, Any]:
        return {
            "coverage": self.parse_coverage_file(workspace),
            "matrix": self.parse_matrix_file(workspace),
            "hunt_state": self.parse_hunt_state(workspace),
            "observations": self.parse_observations_file(workspace),
        }

    def append_surface_endpoints(self, workspace: Path, new_endpoints: List[Dict[str, str]]) -> int:
        """Append newly discovered endpoints (e.g. from OxBurp) into COVERAGE.md and hunt-state.json."""
        if not workspace.exists() or not new_endpoints:
            return 0
        cov = self.parse_coverage_file(workspace)
        existing_nodes = {r["node"] for r in cov["rows"]}
        added = 0
        cov_file = workspace / "COVERAGE.md"
        lines_to_add: List[str] = []
        next_idx = len(cov["rows"]) + 1
        for ep in new_endpoints:
            node = f"{ep.get('method', 'GET').upper()} {ep.get('path', '/')}"
            if node in existing_nodes:
                continue
            existing_nodes.add(node)
            lines_to_add.append(f"C{next_idx:03d} | {node} | discovered | oxburp live feed | {ep.get('source', 'oxburp')}")
            next_idx += 1
            added += 1

        if lines_to_add:
            with cov_file.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(lines_to_add) + "\n")

            hs = self.parse_hunt_state(workspace)
            eps = hs.get("endpoints", [])
            eps.extend(new_endpoints)
            hs["endpoints"] = eps[-500:]
            (workspace / "hunt-state.json").write_text(json.dumps(hs, indent=2) + "\n", encoding="utf-8")
        return added


class VerumXWorkspaceWatcher:
    """Lightweight async watcher polling VerumX8 files for mtime changes and emitting WS updates."""

    WATCHED_FILES = ("COVERAGE.md", "MATRIX.md", "hunt-state.json", "FINDINGS.md", "evidence/observations.jsonl")

    def __init__(self, syncer: VerumXSyncer, poll_interval: float = 2.0) -> None:
        self.syncer = syncer
        self.poll_interval = poll_interval
        self._mtimes: Dict[str, float] = {}
        self._tasks: Dict[str, asyncio.Task[Any]] = {}

    def start_watching(self, engagement_id: str, workspace: Path) -> None:
        if engagement_id in self._tasks and not self._tasks[engagement_id].done():
            return
        self._tasks[engagement_id] = asyncio.create_task(self._watch_loop(engagement_id, workspace))

    def stop_watching(self, engagement_id: str) -> None:
        task = self._tasks.pop(engagement_id, None)
        if task and not task.done():
            task.cancel()

    async def _watch_loop(self, engagement_id: str, workspace: Path) -> None:
        try:
            while True:
                changed: List[str] = []
                for rel in self.WATCHED_FILES:
                    f = workspace / rel
                    if f.exists():
                        key = f"{engagement_id}:{rel}"
                        mtime = f.stat().st_mtime
                        if self._mtimes.get(key) != mtime:
                            self._mtimes[key] = mtime
                            changed.append(rel)
                if changed:
                    snap = self.syncer.sync_workspace_snapshot(workspace)
                    await event_bus.publish(
                        engagement_id,
                        "coverage_update",
                        {
                            "changed_files": changed,
                            "mapped": snap["coverage"]["mapped"],
                            "deep": snap["coverage"]["deep"],
                            "unknown": snap["coverage"]["unknown"],
                            "observations_count": len(snap["observations"]),
                        },
                    )
                await asyncio.sleep(self.poll_interval)
        except asyncio.CancelledError:
            return


verumx_syncer = VerumXSyncer()
