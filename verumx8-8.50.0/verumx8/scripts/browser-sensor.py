#!/usr/bin/env python3
"""Headless browser runtime sensor with Anti-Bot & WAF Stealth evasion for authenticated SPA crawl & network capture. Authorized testing only."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import time
import urllib.parse

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

try:
    from playwright_stealth import Stealth
    STEALTH_AVAILABLE = True
except ImportError:
    STEALTH_AVAILABLE = False


def clean_url(url: str) -> str:
    """Normalize dynamic IDs and tokens in URLs to deduce canonical endpoint shapes."""
    try:
        p = urllib.parse.urlparse(url)
        path = p.path
        # Normalize UUIDs: 8-4-4-4-12 hex
        path = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)", "/{uuid}", path)
        # Normalize Mongo ObjectIds (24 hex characters)
        path = re.sub(r"/[0-9a-fA-F]{24}(?=/|$)", "/{oid}", path)
        # Normalize numeric IDs
        path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
        return urllib.parse.urlunparse((p.scheme, p.netloc, path, "", "", ""))
    except Exception:
        return url


def is_local_proxy_up(host: str = "127.0.0.1", port: int = 8080) -> bool:
    """Check if local proxy port is actively listening without third-party network egress."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def detect_waf_challenge(content: str, title: str) -> tuple[bool, str | None]:
    """Identify if page is halted by Cloudflare Turnstile, DataDome, Akamai, or PerimeterX."""
    c_lower = content.lower()
    t_lower = title.lower()

    # Cloudflare Turnstile / Managed Challenge
    if any(sig in c_lower for sig in ["cf-challenge", "challenge-platform", "_cf_chl_opt", "cf-turnstile"]) or \
       any(sig in t_lower for sig in ["just a moment...", "attention required! | cloudflare", "checking your browser"]):
        return True, "Cloudflare Turnstile/Managed"

    # DataDome
    if "datadome" in c_lower or "protected by datadome" in c_lower:
        return True, "DataDome"

    # PerimeterX / HUMAN Security
    if "px-captcha" in c_lower or "_px3" in c_lower or "perimeterx" in c_lower:
        return True, "PerimeterX / HUMAN"

    # AWS WAF
    if "awswaf" in c_lower or "token-challenge" in c_lower:
        return True, "AWS WAF Challenge"

    # Generic Bot / CAPTCHA
    if any(sig in c_lower for sig in ["g-recaptcha", "hcaptcha", "cf-chl-widget"]):
        return True, "Generic CAPTCHA"

    return False, None


def attempt_turnstile_solve(page, timeout_sec: float = 6.0) -> bool:
    """Attempt natural interaction to let passive/managed Turnstile challenges settle."""
    try:
        start = time.time()
        # Natural cursor movements
        page.mouse.move(100, 100)
        time.sleep(0.3)
        page.mouse.move(250, 320)
        time.sleep(0.2)

        # Check for visible Turnstile iframe checkbox
        for frame in page.frames:
            try:
                checkbox = frame.query_selector("input[type='checkbox'], #challenge-stage, .ctp-checkbox-label")
                if checkbox and checkbox.is_visible():
                    checkbox.click(timeout=1500)
                    break
            except Exception:
                pass

        while time.time() - start < timeout_sec:
            title = page.title()
            content = page.content()
            detected, _ = detect_waf_challenge(content, title)
            if not detected:
                return True
            time.sleep(0.8)
    except Exception:
        pass
    return False


def run_sensor(
    url: str,
    cookie_str: str | None = None,
    bearer: str | None = None,
    wait_sec: float = 6.0,
    headless: bool = True,
    proxy: str | None = None,
    stealth: bool = True,
    extract_storage: bool = False,
) -> dict:
    if not PLAYWRIGHT_AVAILABLE:
        return {"ok": False, "error": "TOOL-ABSENT playwright-python"}

    parsed = urllib.parse.urlparse(url)
    domain = parsed.hostname or "localhost"

    proxy_server = proxy
    target_host = domain
    is_localhost = target_host in {"127.0.0.1", "localhost", "::1"}
    if not proxy_server:
        if os.environ.get("VERUMX8_PROXY"):
            proxy_server = os.environ.get("VERUMX8_PROXY")
        elif not is_localhost and is_local_proxy_up("127.0.0.1", 8080):
            proxy_server = "http://127.0.0.1:8080"

    captured_requests = []
    seen_shapes = set()

    with sync_playwright() as p:
        # Chromium launch arguments engineered to bypass headless fingerprinting
        launch_args = [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--disable-infobars",
            "--window-size=1920,1080",
            "--start-maximized",
            "--no-first-run",
            "--no-service-autorun",
            "--password-store=basic",
        ]

        proxy_cfg = {"server": proxy_server} if proxy_server else None

        # strip automation flag at binary invocation
        browser = p.chromium.launch(
            headless=headless,
            args=launch_args,
            proxy=proxy_cfg,
            ignore_default_args=["--enable-automation"],
        )

        extra_headers = {
            "sec-ch-ua": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "accept-language": "en-US,en;q=0.9",
        }
        if bearer:
            extra_headers["Authorization"] = f"Bearer {bearer}"

        context = browser.new_context(
            viewport={"width": 1920, "height": 1080},
            device_scale_factor=1,
            is_mobile=False,
            has_touch=False,
            locale="en-US",
            timezone_id="America/New_York",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            ignore_https_errors=True,
            extra_http_headers=extra_headers,
        )

        # Apply playwright-stealth evasions
        if stealth and STEALTH_AVAILABLE:
            try:
                Stealth().apply_stealth_sync(context)
            except Exception:
                pass

        # Fallback init script to guarantee navigator.webdriver is masked and chrome runtime is present
        context.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
            window.chrome = window.chrome || {
                runtime: {},
                loadTimes: function() {},
                csi: function() {},
                app: {}
            };
            if (!navigator.plugins || navigator.plugins.length === 0) {
                Object.defineProperty(navigator, 'plugins', {
                    get: () => [
                        { name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer' },
                        { name: 'Chrome PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai' },
                        { name: 'Native Client', filename: 'internal-nacl-plugin' }
                    ]
                });
            }
            if (!navigator.languages || navigator.languages.length === 0) {
                Object.defineProperty(navigator, 'languages', {
                    get: () => ['en-US', 'en']
                });
            }
        """)

        # Set cookies if provided
        if cookie_str:
            cookies_to_add = []
            for item in cookie_str.split(";"):
                if "=" in item:
                    name, val = item.strip().split("=", 1)
                    clean_domain = domain.split(":")[0] if ":" in domain else domain
                    cookies_to_add.append({
                        "name": name.strip(),
                        "value": val.strip(),
                        "domain": clean_domain,
                        "path": "/",
                        "url": url,
                    })
            if cookies_to_add:
                try:
                    context.add_cookies(cookies_to_add)
                except Exception:
                    pass

        page = context.new_page()

        def handle_request(req):
            r_url = req.url
            res_type = req.resource_type
            method = req.method
            if res_type in {"xhr", "fetch", "websocket"}:
                c_url = clean_url(r_url)
                shape = (method, c_url)
                if shape not in seen_shapes:
                    seen_shapes.add(shape)
                    post_data = req.post_data
                    if post_data and len(post_data) > 65536:
                        post_data = post_data[:65536]

                    req_hdrs = {}
                    try:
                        raw_hdrs = req.headers
                        if raw_hdrs:
                            ctype = raw_hdrs.get("content-type")
                            if ctype:
                                req_hdrs["Content-Type"] = ctype
                    except Exception:
                        pass

                    captured_requests.append({
                        "method": method,
                        "url": r_url,
                        "clean_url": c_url,
                        "type": res_type,
                        "post_data": post_data,
                        "headers": req_hdrs,
                    })

        page.on("request", handle_request)

        # Navigate with resilience
        load_error = None
        try:
            page.goto(url, timeout=int(wait_sec * 1000) + 12000, wait_until="networkidle")
        except Exception as e:
            load_error = str(e)
            try:
                page.wait_for_load_state("domcontentloaded", timeout=4000)
            except Exception:
                pass

        # Inspect for WAF / Bot challenge
        initial_title = page.title()
        initial_content = page.content()
        is_challenged, waf_vendor = detect_waf_challenge(initial_content, initial_title)
        waf_resolved = False

        if is_challenged:
            waf_resolved = attempt_turnstile_solve(page, timeout_sec=6.0)

        # Click visible controls so click-only XHR handlers fire (not hover-only).
        try:
            page.wait_for_selector("button, [data-url], [onclick], [role='button']", timeout=4000)
        except Exception:
            pass
        try:
            links = page.query_selector_all(
                "nav a, button, [role='button'], [data-testid], [data-url], [onclick]"
            )
            for el in links[:12]:
                try:
                    if not el.is_visible():
                        continue
                    try:
                        with page.expect_request(
                            lambda r: r.resource_type in {"xhr", "fetch"},
                            timeout=2000,
                        ):
                            el.click(timeout=1000)
                    except Exception:
                        el.click(timeout=800)
                    page.wait_for_timeout(300)
                except Exception:
                    pass
            page.evaluate(
                """() => {
                    document.querySelectorAll('button, [data-url]').forEach((el) => {
                        try { el.click(); } catch (e) {}
                    });
                }"""
            )
        except Exception:
            pass

        try:
            page.wait_for_timeout(1500)
        except Exception:
            pass

        final_url = page.url
        final_title = page.title()

        # Capture client-side storage if requested
        storage_data = {}
        if extract_storage:
            try:
                storage_data = page.evaluate("""() => {
                    const local = {};
                    for (let i = 0; i < localStorage.length; i++) {
                        const k = localStorage.key(i);
                        local[k] = localStorage.getItem(k);
                    }
                    const session = {};
                    for (let i = 0; i < sessionStorage.length; i++) {
                        const k = sessionStorage.key(i);
                        session[k] = sessionStorage.getItem(k);
                    }
                    return { localStorage: local, sessionStorage: session };
                }""")
            except Exception:
                pass

        browser.close()

    return {
        "ok": True,
        "initial_url": url,
        "final_url": final_url,
        "page_title": final_title,
        "stealth_active": stealth and STEALTH_AVAILABLE,
        "proxy_used": proxy_server,
        "waf_challenge": {
            "detected": is_challenged,
            "vendor": waf_vendor,
            "resolved": waf_resolved,
        },
        "captured_count": len(captured_requests),
        "requests": captured_requests,
        "storage": storage_data if extract_storage else None,
        "note": load_error if load_error and len(captured_requests) == 0 else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Authenticated Headless Browser Traffic & Route Sensor with Anti-Bot Stealth")
    parser.add_argument("--url", required=True, help="Target URL to load in browser")
    parser.add_argument("--cookie", help="Cookie string to inject, e.g. 'sid=abc; user=123'")
    parser.add_argument("--bearer", help="Bearer authorization token")
    parser.add_argument("--wait", type=float, default=6.0, help="Wait time in seconds for SPA networkidle")
    parser.add_argument("--proxy", help="Proxy URL (defaults to auto-detecting Caido on 127.0.0.1:8080)")
    parser.add_argument("--no-proxy", action="store_true", help="Disable proxy routing")
    parser.add_argument("--no-stealth", action="store_true", help="Disable stealth evasion masking")
    parser.add_argument("--extract-storage", action="store_true", help="Extract localStorage/sessionStorage auth tokens")
    args = parser.parse_args()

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

    result = run_sensor(
        args.url,
        cookie_str=args.cookie,
        bearer=args.bearer,
        wait_sec=args.wait,
        proxy=proxy,
        stealth=not args.no_stealth,
        extract_storage=args.extract_storage,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
