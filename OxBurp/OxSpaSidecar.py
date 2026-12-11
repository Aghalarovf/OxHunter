#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OxSpaSidecar.py -- Playwright Headless SPA Sidecar for OxCrawler.

Launches headless Chromium routed through Burp Suite Proxy (default
http://127.0.0.1:8080) so all SPA navigation, DOM-rendered routes, clicks,
scrolls, XHR/Fetch, and GraphQL requests flow natively through:
    Playwright Chromium -> Burp Proxy -> OxBurp -> OxHunter

Streams newline-delimited JSON (JSONL) discovery events to stdout so
OxCrawler can display SPA routes, XHR/API calls, and DOM-rendered forms live.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlparse

DEFAULT_EXCLUDE_TOKENS = [
    "logout", "signout", "sign-out", "log-out", "logoff", "log_out",
    "delete", "remove", "deactivate", "unsubscribe", "destroy", "revoke",
]

CSRF_HINT_RE = re.compile(
    r"(?:csrf|xsrf|_token|authenticity_token|requestverificationtoken|nonce|antiforgery)",
    re.IGNORECASE,
)

WAF_SIGNATURES = [
    ("Cloudflare Challenge", ("cf-challenge", "challenge-platform", "_cf_chl_opt", "cf-turnstile", "just a moment...", "attention required! | cloudflare")),
    ("DataDome", ("datadome", "protected by datadome")),
    ("PerimeterX / HUMAN", ("px-captcha", "_px3", "perimeterx")),
    ("AWS WAF", ("awswaf", "token-challenge")),
    ("CAPTCHA", ("g-recaptcha", "hcaptcha", "cf-chl-widget")),
]


def emit(event_type: str, **payload: Any) -> None:
    record = {"event": event_type}
    record.update(payload)
    sys.stdout.write(json.dumps(record, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def bare_domain(host: str) -> str:
    h = (host or "").lower()
    return h[4:] if h.startswith("www.") else h


def is_internal(url: str, seed_host: str) -> bool:
    try:
        host = bare_domain(urlparse(url).hostname or "")
        seed = bare_domain(seed_host)
        return bool(host) and (host == seed or host.endswith("." + seed))
    except Exception:
        return False


def parse_exclude_tokens(raw: str) -> list[str]:
    tokens = []
    if not raw:
        return list(DEFAULT_EXCLUDE_TOKENS)
    for part in re.split(r"[,;\r\n]+", raw):
        tok = part.strip().strip("/").lower()
        if tok:
            tokens.append(tok)
    return tokens or list(DEFAULT_EXCLUDE_TOKENS)


def is_excluded_url(url: str, exclude_tokens: list[str]) -> bool:
    try:
        parsed = urlparse(url)
        path = (parsed.path or "").lower()
        query = (parsed.query or "").lower()
    except Exception:
        return False
    for tok in exclude_tokens:
        if re.search(r"(?:^|/)" + re.escape(tok) + r"(?:/|$|\.)", path):
            return True
        if tok in ("logout", "signout", "sign-out", "log-out", "logoff", "log_out") and query:
            if re.search(r"(?:^|&|=)" + re.escape(tok) + r"(?:&|$)", query):
                return True
    return False


def is_excluded_text(text: str, exclude_tokens: list[str]) -> bool:
    low = (text or "").strip().lower()
    if not low:
        return False
    for tok in exclude_tokens:
        if re.search(r"\b" + re.escape(tok.replace("-", " ")) + r"\b", low) or tok in low:
            return True
    return False


def detect_waf_challenge(content: str, title: str) -> tuple[bool, str | None]:
    c_low = (content or "")[:8000].lower()
    t_low = (title or "").lower()
    for vendor, sigs in WAF_SIGNATURES:
        if any(s in c_low or s in t_low for s in sigs):
            return True, vendor
    return False, None


def read_headers_from_stdin() -> list[tuple[str, str]]:
    try:
        raw = sys.stdin.read().strip()
        if not raw:
            return []
        data = json.loads(raw)
        pairs: list[tuple[str, str]] = []
        if isinstance(data, list):
            for item in data:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    pairs.append((str(item[0]), str(item[1])))
        elif isinstance(data, dict):
            for k, v in data.items():
                pairs.append((str(k), str(v)))
        return pairs
    except Exception:
        return []


def run_spa_crawl(
    seed_url: str,
    proxy_url: str | None,
    headers: list[tuple[str, str]],
    exclude_tokens: list[str],
    max_pages: int = 20,
    max_depth: int = 2,
    wait_sec: float = 4.0,
) -> int:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        emit(
            "error",
            code="PLAYWRIGHT_MISSING",
            message=(
                "Playwright is not installed in Python 3. "
                "Install with: pip install playwright && python -m playwright install chromium"
            ),
        )
        return 2

    parsed_seed = urlparse(seed_url)
    seed_host = parsed_seed.hostname or ""
    if not seed_host:
        emit("error", message="Invalid seed URL: " + seed_url)
        return 1

    # Split Cookie vs extra HTTP headers
    cookie_parts: list[str] = []
    extra_headers: dict[str, str] = {}
    custom_ua: str | None = None
    for name, val in headers:
        low = name.lower()
        if low == "cookie":
            cookie_parts.append(val)
        elif low == "user-agent":
            custom_ua = val
        elif low not in ("host", "content-length"):
            extra_headers[name] = val

    cookie_str = "; ".join(p for p in cookie_parts if p)

    queue: deque[tuple[str, int, str]] = deque()
    queue.append((seed_url, 0, "SPA (Seed)"))
    visited_pages: set[str] = {seed_url}
    seen_requests: set[tuple[str, str]] = set()
    seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()
    pages_crawled = 0
    requests_emitted = 0

    emit(
        "status",
        message="Launching Headless Chromium via {}".format(proxy_url or "direct connection"),
    )

    try:
        with sync_playwright() as p:
            launch_args = [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
                "--disable-infobars",
                "--window-size=1440,900",
            ]
            proxy_cfg = {"server": proxy_url} if proxy_url else None
            browser = p.chromium.launch(
                headless=True,
                args=launch_args,
                proxy=proxy_cfg,
                ignore_default_args=["--enable-automation"],
            )

            ctx_kwargs: dict[str, Any] = {
                "viewport": {"width": 1440, "height": 900},
                "ignore_https_errors": True,
                "extra_http_headers": extra_headers,
            }
            if custom_ua:
                ctx_kwargs["user_agent"] = custom_ua
            else:
                ctx_kwargs["user_agent"] = (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                )

            context = browser.new_context(**ctx_kwargs)
            context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });"
            )

            if cookie_str:
                cookies_to_add = []
                for item in cookie_str.split(";"):
                    item = item.strip()
                    if "=" not in item:
                        continue
                    cname, cval = item.split("=", 1)
                    cname = cname.strip()
                    if not cname:
                        continue
                    cookies_to_add.append({
                        "name": cname,
                        "value": cval.strip(),
                        "url": seed_url,
                    })
                if cookies_to_add:
                    try:
                        context.add_cookies(cookies_to_add)
                    except Exception as exc:
                        emit("status", message="Cookie seed warning: {}".format(exc))

            page = context.new_page()
            current_context = {"url": seed_url, "depth": 0}

            def on_response(resp):
                nonlocal requests_emitted
                try:
                    req = resp.request
                    r_url = req.url
                    if not r_url.startswith(("http://", "https://")):
                        return
                    res_type = req.resource_type
                    method = (req.method or "GET").upper()
                    key = (method, r_url)
                    if key in seen_requests:
                        return
                    seen_requests.add(key)

                    ctype = ""
                    try:
                        ctype = resp.headers.get("content-type", "")
                    except Exception:
                        pass

                    post_data = ""
                    try:
                        pd = req.post_data
                        if pd:
                            post_data = pd[:4096]
                    except Exception:
                        pass

                    requests_emitted += 1
                    emit(
                        "request",
                        url=r_url,
                        method=method,
                        status=resp.status,
                        content_type=ctype,
                        resource_type=res_type,
                        is_internal=is_internal(r_url, seed_host),
                        depth=current_context["depth"],
                        source="SPA ({}) {}".format(res_type, current_context["url"]),
                        post_data=post_data,
                    )
                except Exception:
                    pass

            page.on("response", on_response)

            while queue and pages_crawled < max_pages:
                target_url, depth, _source = queue.popleft()
                if is_excluded_url(target_url, exclude_tokens):
                    continue

                current_context["url"] = target_url
                current_context["depth"] = depth
                pages_crawled += 1
                emit(
                    "status",
                    message="SPA rendering ({}/{}): {}".format(pages_crawled, max_pages, target_url),
                )

                try:
                    page.goto(
                        target_url,
                        timeout=int(wait_sec * 1000) + 12000,
                        wait_until="networkidle",
                    )
                except Exception:
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=4000)
                    except Exception:
                        pass

                try:
                    title = page.title()
                    html_content = page.content()
                except Exception:
                    continue

                waf_hit, waf_vendor = detect_waf_challenge(html_content, title)
                if waf_hit:
                    emit("waf", url=target_url, vendor=waf_vendor or "WAF/CAPTCHA")
                    continue

                # Gentle scroll to trigger lazy-loaded XHRs / infinite scroll
                try:
                    page.evaluate("window.scrollTo(0, Math.min(document.body.scrollHeight, 1800))")
                    page.wait_for_timeout(450)
                    page.evaluate("window.scrollTo(0, 0)")
                except Exception:
                    pass

                # Extract DOM-rendered forms (catches React/Vue/Angular hydrated forms & CSRF tokens)
                try:
                    dom_forms = page.evaluate("""() => {
                        const out = [];
                        document.querySelectorAll('form').forEach((f) => {
                            const method = (f.getAttribute('method') || 'GET').toUpperCase();
                            const action = f.getAttribute('action') || window.location.href;
                            const enctype = f.getAttribute('enctype') || 'application/x-www-form-urlencoded';
                            const fields = [];
                            f.querySelectorAll('input, select, textarea, button[name]').forEach((el) => {
                                const name = el.getAttribute('name') || '';
                                if (!name) return;
                                const tag = el.tagName.toLowerCase();
                                const ftype = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : tag;
                                let val = el.value || el.getAttribute('value') || '';
                                if (tag === 'select' && !val && el.options && el.options.length > 0) {
                                    val = el.options[0].value || '';
                                }
                                fields.push({ name, type: ftype, value: String(val).slice(0, 200), hidden: ftype === 'hidden' });
                            });
                            out.push({ method, action, enctype, fields });
                        });
                        return out;
                    }""")
                    for f in dom_forms or []:
                        action_abs = urljoin(page.url, f.get("action") or page.url)
                        method = (f.get("method") or "GET").upper()
                        fields = f.get("fields") or []
                        for fld in fields:
                            if fld.get("hidden") and fld.get("name", "").lower() in ("_method", "method"):
                                override = (fld.get("value") or "").strip().upper()
                                if override in ("POST", "PUT", "PATCH", "DELETE"):
                                    method = override
                        names_key = tuple(sorted(fld.get("name", "") for fld in fields))
                        fkey = (method, action_abs, names_key)
                        if fkey not in seen_forms:
                            seen_forms.add(fkey)
                            csrf_names = [
                                fld["name"]
                                for fld in fields
                                if CSRF_HINT_RE.search(fld.get("name", ""))
                            ]
                            hidden_names = [
                                fld["name"]
                                for fld in fields
                                if fld.get("hidden")
                            ]
                            emit(
                                "form",
                                method=method,
                                action=action_abs,
                                enctype=f.get("enctype") or "application/x-www-form-urlencoded",
                                fields=fields,
                                hidden_fields=hidden_names,
                                csrf_fields=csrf_names,
                                source="SPA DOM: " + page.url,
                            )
                except Exception:
                    pass

                # Extract rendered links (including SPA router hrefs and data-url/data-href)
                if depth < max_depth:
                    try:
                        dom_links = page.evaluate("""() => {
                            const urls = new Set();
                            document.querySelectorAll('a[href], [data-href], [data-url]').forEach((el) => {
                                const h = el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-url');
                                if (h && !h.startsWith('javascript:') && !h.startsWith('mailto:') && !h.startsWith('tel:')) {
                                    urls.add(h);
                                }
                            });
                            return Array.from(urls);
                        }""")
                        for raw_link in dom_links or []:
                            abs_link = urljoin(page.url, raw_link)
                            if not abs_link.startswith(("http://", "https://")):
                                continue
                            if is_internal(abs_link, seed_host) and not is_excluded_url(abs_link, exclude_tokens):
                                if abs_link not in visited_pages:
                                    visited_pages.add(abs_link)
                                    queue.append((abs_link, depth + 1, "SPA DOM: " + page.url))
                    except Exception:
                        pass

                # Safe interactive clicking (tabs / nav buttons / accordions) to trigger XHR/GraphQL
                try:
                    candidates = page.query_selector_all(
                        "nav a, [role='tab'], button, [role='button'], [data-url]"
                    )
                    clicked = 0
                    for el in candidates[:20]:
                        if clicked >= 8:
                            break
                        try:
                            if not el.is_visible():
                                continue
                            label_text = (
                                (el.inner_text() or "")
                                + " "
                                + (el.get_attribute("aria-label") or "")
                                + " "
                                + (el.get_attribute("href") or "")
                                + " "
                                + (el.get_attribute("id") or "")
                            )
                            if is_excluded_text(label_text, exclude_tokens):
                                continue
                            href = el.get_attribute("href") or ""
                            if href and not is_internal(urljoin(page.url, href), seed_host):
                                continue
                            el.click(timeout=900)
                            clicked += 1
                            page.wait_for_timeout(350)
                        except Exception:
                            pass
                except Exception:
                    pass

                # Wait briefly for trailing XHR/GraphQL responses
                try:
                    page.wait_for_timeout(700)
                except Exception:
                    pass

            browser.close()

    except Exception as exc:
        emit("error", message="Playwright SPA sidecar failed: {}".format(exc))
        return 1

    emit("done", pages=pages_crawled, requests=requests_emitted)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="OxCrawler Playwright Headless SPA Sidecar")
    ap.add_argument("--url", required=True, help="Seed URL")
    ap.add_argument("--proxy", default="http://127.0.0.1:8080", help="Burp Proxy URL")
    ap.add_argument("--no-proxy", action="store_true", help="Disable proxy")
    ap.add_argument("--exclude", default="", help="Comma-separated exclude path tokens")
    ap.add_argument("--max-pages", type=int, default=20, help="Max SPA pages to visit")
    ap.add_argument("--max-depth", type=int, default=2, help="Max SPA link depth")
    ap.add_argument("--wait", type=float, default=4.0, help="Wait timeout in seconds")
    ap.add_argument("--headers-stdin", action="store_true", help="Read JSON headers from stdin")
    args = ap.parse_args()

    headers = read_headers_from_stdin() if args.headers_stdin else []
    proxy = None if args.no_proxy else (args.proxy.strip() or None)
    if proxy and "://" not in proxy:
        proxy = "http://" + proxy

    exclude_tokens = parse_exclude_tokens(args.exclude)
    return run_spa_crawl(
        seed_url=args.url,
        proxy_url=proxy,
        headers=headers,
        exclude_tokens=exclude_tokens,
        max_pages=max(1, args.max_pages),
        max_depth=max(0, args.max_depth),
        wait_sec=max(1.0, args.wait),
    )


if __name__ == "__main__":
    raise SystemExit(main())
