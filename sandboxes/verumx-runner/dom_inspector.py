#!/usr/bin/env python3
"""Playwright Chromium DOM Inspector & Live Browser Frame Capture for OxHunter verumx-runner."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse


SECURITY_HEADER_NAMES = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
)


def _parse_viewport(raw: str) -> Dict[str, int]:
    try:
        w_str, h_str = raw.lower().split("x", 1)
        return {"width": max(640, min(1920, int(w_str))), "height": max(400, min(1200, int(h_str)))}
    except Exception:
        return {"width": 1280, "height": 720}


def inspect_url(
    url: str,
    screenshot_path: str = "",
    timeout_ms: int = 20000,
    wait_ms: int = 800,
    viewport: str = "1280x720",
) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"ok": False, "requested_url": url, "error": f"Playwright unavailable: {exc}"}

    parsed_req = urlparse(url)
    origin_host = (parsed_req.netloc or "").lower()
    vp = _parse_viewport(viewport)

    xhr_and_fetch: List[Dict[str, Any]] = []
    console_messages: List[Dict[str, str]] = []
    security_headers: Dict[str, str] = {}
    status_code = 0
    final_url = url
    title = ""
    forms: List[Dict[str, Any]] = []
    same_origin_routes: List[str] = []
    script_urls: List[str] = []
    framework_signals: List[str] = []
    cookies_meta: List[Dict[str, Any]] = []
    saved_screenshot = ""
    screenshot_bytes = 0

    proxy_url = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("VERUMX8_PROXY")
        or ""
    ).strip()

    try:
        with sync_playwright() as p:
            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "args": [
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                ],
            }
            if proxy_url:
                launch_kwargs["proxy"] = {"server": proxy_url}

            browser = p.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context(
                    viewport=vp,
                    ignore_https_errors=True,
                    user_agent=(
                        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 OxHunter/1.0"
                    ),
                )
                page = context.new_page()

                def _on_response(resp: Any) -> None:
                    try:
                        req = resp.request
                        rtype = getattr(req, "resource_type", "")
                        if rtype in ("xhr", "fetch"):
                            xhr_and_fetch.append(
                                {
                                    "url": str(resp.url)[:300],
                                    "method": str(req.method or "GET").upper(),
                                    "status": int(resp.status),
                                    "type": rtype,
                                }
                            )
                    except Exception:
                        pass

                def _on_console(msg: Any) -> None:
                    try:
                        if len(console_messages) < 20:
                            console_messages.append(
                                {"type": str(msg.type), "text": str(msg.text)[:300]}
                            )
                    except Exception:
                        pass

                page.on("response", _on_response)
                page.on("console", _on_console)

                resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_load_state("networkidle", timeout=min(5000, timeout_ms))
                except Exception:
                    pass
                if wait_ms > 0:
                    page.wait_for_timeout(min(wait_ms, 3000))

                if resp is not None:
                    status_code = int(resp.status)
                    hdrs = resp.headers or {}
                    for hname in SECURITY_HEADER_NAMES:
                        if hname in hdrs:
                            security_headers[hname] = str(hdrs[hname])[:300]

                final_url = page.url or url
                try:
                    title = (page.title() or "")[:200]
                except Exception:
                    title = ""

                # Extract forms and same-origin links from live DOM
                try:
                    dom_data = page.evaluate(
                        """() => {
                            const forms = Array.from(document.querySelectorAll('form')).slice(0, 20).map(f => ({
                                method: (f.getAttribute('method') || 'GET').toUpperCase(),
                                action: f.getAttribute('action') || '',
                                inputs: Array.from(f.querySelectorAll('input,select,textarea')).slice(0, 25).map(i => ({
                                    name: i.getAttribute('name') || '',
                                    type: (i.getAttribute('type') || i.tagName.toLowerCase()).toLowerCase()
                                })).filter(i => i.name)
                            }));
                            const hrefs = Array.from(document.querySelectorAll('a[href]'))
                                .map(a => a.getAttribute('href') || '')
                                .filter(Boolean)
                                .slice(0, 120);
                            const scripts = Array.from(document.querySelectorAll('script[src]'))
                                .map(s => s.getAttribute('src') || '')
                                .filter(Boolean)
                                .slice(0, 60);
                            const signals = [];
                            if (document.querySelector('[ng-app], [data-ng-app]')) signals.push('angularjs-ng-app');
                            if (typeof window.angular !== 'undefined') signals.push('window.angular');
                            if (typeof window.React !== 'undefined') signals.push('window.React');
                            if (typeof window.jQuery !== 'undefined') signals.push('window.jQuery');
                            return { forms, hrefs, scripts, signals };
                        }"""
                    )
                    if isinstance(dom_data, dict):
                        forms = dom_data.get("forms") or []
                        framework_signals = [str(s) for s in (dom_data.get("signals") or [])][:20]
                        seen_scripts = set()
                        for raw_src in dom_data.get("scripts") or []:
                            abs_s = urljoin(final_url, str(raw_src))
                            if abs_s not in seen_scripts:
                                seen_scripts.add(abs_s)
                                script_urls.append(abs_s)
                        seen_routes = set()
                        for raw_href in dom_data.get("hrefs") or []:
                            abs_u = urljoin(final_url, str(raw_href))
                            pu = urlparse(abs_u)
                            if pu.scheme in ("http", "https") and pu.netloc.lower() == origin_host:
                                route = f"{pu.path or '/'}{('?' + pu.query) if pu.query else ''}"
                                if route not in seen_routes:
                                    seen_routes.add(route)
                                    same_origin_routes.append(route)
                        for f in forms:
                            act = str(f.get("action") or "").strip()
                            if act:
                                abs_a = urljoin(final_url, act)
                                pa = urlparse(abs_a)
                                if pa.scheme in ("http", "https") and pa.netloc.lower() == origin_host:
                                    aroute = f"{pa.path or '/'}{('?' + pa.query) if pa.query else ''}"
                                    f["action"] = aroute
                                    if aroute not in seen_routes:
                                        seen_routes.add(aroute)
                                        same_origin_routes.append(aroute)
                except Exception:
                    pass

                # Cookie metadata ONLY (never expose raw cookie values)
                try:
                    for c in context.cookies()[:25]:
                        cookies_meta.append(
                            {
                                "name": str(c.get("name") or ""),
                                "domain": str(c.get("domain") or ""),
                                "path": str(c.get("path") or "/"),
                                "httpOnly": bool(c.get("httpOnly")),
                                "secure": bool(c.get("secure")),
                                "sameSite": str(c.get("sameSite") or ""),
                            }
                        )
                except Exception:
                    pass

                # Optional Live Browser JPEG screenshot
                if screenshot_path:
                    out_path = Path(screenshot_path)
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    raw_img = page.screenshot(type="jpeg", quality=72, full_page=False)
                    tmp_path = out_path.with_suffix(".tmp")
                    tmp_path.write_bytes(raw_img)
                    os.replace(tmp_path, out_path)
                    saved_screenshot = str(out_path)
                    screenshot_bytes = len(raw_img)

                context.close()
            finally:
                browser.close()
    except Exception as exc:
        return {
            "ok": False,
            "requested_url": url,
            "final_url": final_url,
            "status_code": status_code,
            "error": f"{type(exc).__name__}: {exc}"[:400],
        }

    return {
        "ok": True,
        "requested_url": url,
        "final_url": final_url,
        "status_code": status_code,
        "title": title,
        "forms": forms[:20],
        "same_origin_routes": same_origin_routes[:80],
        "script_urls": script_urls[:60],
        "framework_signals": framework_signals,
        "xhr_and_fetch": xhr_and_fetch[:30],
        "security_headers": security_headers,
        "cookies_meta": cookies_meta,
        "console_messages": console_messages,
        "screenshot_path": saved_screenshot,
        "screenshot_bytes": screenshot_bytes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="OxHunter Playwright DOM Inspector & Live Browser Frame Capture")
    parser.add_argument("--url", required=True, help="Target HTTP/HTTPS URL")
    parser.add_argument("--screenshot", default="", help="Optional output JPEG file path")
    parser.add_argument("--timeout", type=int, default=20000, help="Navigation timeout in ms")
    parser.add_argument("--wait-ms", type=int, default=800, help="Post-load settle wait in ms")
    parser.add_argument("--viewport", default="1280x720", help="Viewport WxH")
    args = parser.parse_args()

    result = inspect_url(
        url=args.url,
        screenshot_path=args.screenshot,
        timeout_ms=args.timeout,
        wait_ms=args.wait_ms,
        viewport=args.viewport,
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
