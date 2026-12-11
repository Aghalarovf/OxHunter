from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from integrations.verumx_sync import verumx_syncer
from models.entities import Engagement, TrafficEvent
from orchestrator.events import event_bus

JS_ROUTE_RE = re.compile(r"""['"`](/api/[a-zA-Z0-9_./{}:-]+|/v[0-9]+/[a-zA-Z0-9_./{}:-]+|/graphql[a-zA-Z0-9_./-]*)['"`]""")


class OxBurpBridge:
    """Normalizes OxBurp.py JSONL HTTP history & JS-Files/javascript_files.json into OxHunter DB and VerumX8 surface."""

    @staticmethod
    def parse_jsonl_text(jsonl_text: str) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        for raw in (jsonl_text or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    entries.append(obj)
            except json.JSONDecodeError:
                continue
        return entries

    @staticmethod
    def parse_js_files_payload(js_files: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
        """Normalize OxBurp JsExtractor entries ({js_name, js_content}) and extract passive API route references."""
        normalized_js: List[Dict[str, Any]] = []
        discovered_endpoints: List[Dict[str, str]] = []
        seen_routes = set()

        for item in js_files or []:
            js_name = str(item.get("js_name") or item.get("name") or "unknown.js")
            js_content = str(item.get("js_content") or item.get("content") or "")
            routes = sorted(set(JS_ROUTE_RE.findall(js_content)))
            normalized_js.append(
                {
                    "js_name": js_name,
                    "size_bytes": len(js_content.encode("utf-8")),
                    "extracted_routes": routes,
                    "preview": js_content[:240],
                }
            )
            for route in routes:
                if route not in seen_routes:
                    seen_routes.add(route)
                    discovered_endpoints.append(
                        {"method": "GET", "path": route, "source": f"oxburp-js:{js_name}"}
                    )
        return normalized_js, discovered_endpoints

    @staticmethod
    def normalize_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize an OxBurp.py build_entry() dict into TrafficEvent fields."""
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or entry.get("url") or "")
        parsed = urlparse(url) if url else None
        method = str(req.get("method") or entry.get("method") or "GET").upper()
        resp_headers = resp.get("headers") or {}
        req_headers = req.get("headers") or {}

        content_type = ""
        for k, v in resp_headers.items():
            if k.lower() == "content-type":
                content_type = str(v)
                break

        status_code = int(resp.get("status_code") or entry.get("status_code") or 200)
        elapsed_seconds = float(entry.get("elapsed_seconds") or 0.0)
        block_reason = ""
        for k, v in resp_headers.items():
            if k.lower() == "x-oxhunter-block-reason":
                block_reason = str(v)
                break

        return {
            "source": str(entry.get("source") or "oxburp"),
            "request_id": str(entry.get("request_id") or ""),
            "method": method,
            "url": url,
            "host": (parsed.netloc.lower() if parsed and parsed.netloc else ""),
            "path": (parsed.path or "/" if parsed else "/"),
            "status_code": status_code,
            "content_type": content_type[:120],
            "elapsed_ms": round(elapsed_seconds * 1000.0, 2),
            "blocked": bool(block_reason),
            "block_reason": block_reason,
            "request_headers": req_headers if isinstance(req_headers, dict) else {},
            "request_body_preview": str(req.get("body") or "")[:1000],
            "response_headers": resp_headers if isinstance(resp_headers, dict) else {},
            "response_body_preview": str(resp.get("body_preview") or "")[:1000],
        }

    async def ingest_to_engagement(
        self,
        db: Any,
        engagement: Engagement,
        entries: Optional[List[Dict[str, Any]]] = None,
        jsonl_text: Optional[str] = None,
        js_files: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        all_entries = list(entries or [])
        if jsonl_text:
            all_entries.extend(self.parse_jsonl_text(jsonl_text))

        surface_endpoints: List[Dict[str, str]] = []
        created_events = 0
        for raw_entry in all_entries:
            norm = self.normalize_entry(raw_entry)
            if not norm["url"]:
                continue
            ev = TrafficEvent(
                organization_id=engagement.organization_id,
                engagement_id=engagement.id,
                **norm,
            )
            db.add(ev)
            created_events += 1
            surface_endpoints.append(
                {"method": norm["method"], "path": norm["path"], "source": "oxburp"}
            )

        norm_js, js_endpoints = self.parse_js_files_payload(js_files or [])
        if norm_js:
            existing_js = list(engagement.js_files or [])
            by_name = {j.get("js_name"): j for j in existing_js}
            for item in norm_js:
                by_name[item["js_name"]] = item
            engagement.js_files = list(by_name.values())
            surface_endpoints.extend(js_endpoints)

        # Feed newly discovered surface into VerumX8 workspace if present
        verumx_added = 0
        if engagement.workspace_path and surface_endpoints:
            ws_path = Path(engagement.workspace_path)
            if ws_path.exists():
                verumx_added = verumx_syncer.append_surface_endpoints(ws_path, surface_endpoints)
                cov = verumx_syncer.parse_coverage_file(ws_path)
                engagement.coverage_mapped = cov["mapped"]
                engagement.coverage_deep = cov["deep"]
                engagement.coverage_unknown = cov["unknown"]

        await db.commit()

        await event_bus.publish(
            engagement.id,
            "oxburp_ingest",
            {
                "traffic_ingested": created_events,
                "js_files_ingested": len(norm_js),
                "surface_endpoints_added": verumx_added,
            },
        )
        return {
            "engagement_id": engagement.id,
            "traffic_ingested": created_events,
            "js_files_ingested": len(norm_js),
            "js_routes_extracted": len(js_endpoints),
            "verumx_surface_added": verumx_added,
        }


class OxBurpFileWatcher:
    """Watches an OxBurp.py JSONL output file and sibling JS-Files/javascript_files.json for live updates."""

    def __init__(self, jsonl_path: Path, poll_interval: float = 2.0) -> None:
        self.jsonl_path = jsonl_path
        self.js_file_path = jsonl_path.parent / "JS-Files" / "javascript_files.json"
        self.poll_interval = poll_interval
        self._offset = 0
        self._last_js_mtime = 0.0
        self._task: Optional[asyncio.Task[Any]] = None

    def read_new_entries(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        entries: List[Dict[str, Any]] = []
        js_files: List[Dict[str, Any]] = []

        if self.jsonl_path.exists():
            size = self.jsonl_path.stat().st_size
            if size < self._offset:
                self._offset = 0
            with self.jsonl_path.open("r", encoding="utf-8", errors="ignore") as fh:
                fh.seek(self._offset)
                chunk = fh.read()
                self._offset = fh.tell()
            entries = OxBurpBridge.parse_jsonl_text(chunk)

        if self.js_file_path.exists():
            mtime = self.js_file_path.stat().st_mtime
            if mtime != self._last_js_mtime:
                self._last_js_mtime = mtime
                try:
                    data = json.loads(self.js_file_path.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(data, list):
                        js_files = data
                except Exception:
                    pass

        return entries, js_files

    def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()


oxburp_bridge = OxBurpBridge()
