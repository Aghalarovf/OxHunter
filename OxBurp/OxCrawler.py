# -*- coding: utf-8 -*-
import os
import sys
import re
import json
import time
import hashlib
import random
import threading
from datetime import datetime
from email import utils as email_utils

from burp import IBurpExtender, ITab, IContextMenuFactory, IHttpService

from javax.swing import (JPanel, JLabel, JTable, JScrollPane, JMenuItem,
                         BorderFactory, JTree, JTextField, JButton, JCheckBox,
                         JSpinner, SpinnerNumberModel, Box, BoxLayout,
                         JTabbedPane, JRadioButton, ButtonGroup, JSeparator,
                         SwingUtilities, JToggleButton, JSplitPane,
                         JComboBox, JTextArea, JPopupMenu, RowFilter,
                         SwingConstants, JFileChooser)
from javax.swing.filechooser import FileNameExtensionFilter
from javax.swing.table import DefaultTableModel, DefaultTableCellRenderer, TableRowSorter
from javax.swing.tree import DefaultMutableTreeNode, DefaultTreeModel, DefaultTreeCellRenderer
from javax.swing.event import DocumentListener
from java.awt import (Font, Color, BorderLayout, Dimension, FlowLayout,
                      GridBagLayout, GridBagConstraints, Insets, Cursor,
                      RenderingHints, BasicStroke, Toolkit)
from java.awt.datatransfer import StringSelection
from java.awt.event import MouseAdapter, FocusAdapter
from java.util import ArrayList
from java.net import URL as JavaURL
from java.lang import ProcessBuilder
from java.io import BufferedReader, InputStreamReader, OutputStreamWriter

try:
    import Queue as _queue
except ImportError:
    import queue as _queue


def _ts():
    return datetime.utcnow().strftime("%H:%M:%S")


def _log_info(msg):
    sys.stdout.write("[{}] {}\n".format(_ts(), msg))


def _log_error(msg):
    sys.stderr.write("[{}] ERROR: {}\n".format(_ts(), msg))


def _parse_header_list(header_list):
    result = {}
    for i in range(1, len(header_list)):
        raw = str(header_list[i])
        if ": " in raw:
            k, v = raw.split(": ", 1)
            result[k.lower()] = v
    return result


def _http_version_of(first_line):
    if "HTTP/2"   in first_line: return "HTTP/2"
    if "HTTP/1.0" in first_line: return "HTTP/1.0"
    return "HTTP/1.1"


LINK_ATTR_RE = re.compile(
    r"""(?<![-\w])(?:href|src|data-src|formaction)\s*=\s*["']([^"'#\s>]+)["']""",
    re.IGNORECASE
)

FORM_ACTION_ATTR_RE = re.compile(
    r"""<form\b[^>]*?(?<![-\w])action\s*=\s*["']([^"'#\s>]+)["']""",
    re.IGNORECASE | re.DOTALL
)

CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')]+)["']?\s*\)""", re.IGNORECASE)

META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv=["']refresh["'][^>]*content=["'][^;]+;\s*url=([^"']+)["']""",
    re.IGNORECASE
)

DISALLOW_RE = re.compile(r"^\s*Disallow\s*:\s*(.*)$", re.IGNORECASE)
ALLOW_RE = re.compile(r"^\s*Allow\s*:\s*(.*)$", re.IGNORECASE)
SITEMAP_RE = re.compile(r"^\s*Sitemap\s*:\s*(.*)$", re.IGNORECASE)
SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)

CATEGORY_EXT_MAP = {
    "Pages": set(["html", "htm", "php", "asp", "aspx", "jsp", "cfm", ""]),
    "Scripts": set(["js", "mjs", "jsx", "ts"]),
    "CSS": set(["css", "scss", "less"]),
    "Images": set(["png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp"]),
    "Documents": set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
                      "csv", "txt", "xml", "json"]),
    "Fonts": set(["woff", "woff2", "ttf", "eot", "otf"]),
    "Media": set(["mp4", "mp3", "avi", "mov", "wav", "webm"]),
}

CATEGORY_COLORS = {
    "Pages":     Color(0x2980B9),
    "Scripts":   Color(0xE67E22),
    "CSS":       Color(0x8E44AD),
    "Images":    Color(0x27AE60),
    "Documents": Color(0xC0392B),
    "Fonts":     Color(0x16A085),
    "Media":     Color(0xD35400),
    "Other":     Color(0x7F8C8D),
}


def categorize_url(url):
    try:
        path = url.split("?")[0].split("#")[0]
        last = path.rstrip("/").split("/")[-1]
        ext = last.split(".")[-1].lower() if "." in last else ""
    except Exception:
        ext = ""
    for cat, exts in CATEGORY_EXT_MAP.items():
        if ext in exts:
            return cat
    return "Other"


def normalize_pattern(path):
    segments = path.split("/")
    out = []
    for seg in segments:
        if re.match(r"^\d+$", seg):
            out.append("{num}")
        elif re.match(r"^[0-9a-fA-F]{8,}$", seg) and len(seg) >= 16:
            out.append("{hash}")
        elif re.match(r"^[0-9a-fA-F-]{20,}$", seg):
            out.append("{uuid}")
        else:
            out.append(seg)
    return "/".join(out)


INVALID_URL_CHARS_RE = re.compile(r"""[(){}`<>"'\\\s]""")
IDENTIFIER_LIST_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(,[A-Za-z_$][A-Za-z0-9_$,]*)+$")


def _looks_like_garbage_url(resolved_str):
    if INVALID_URL_CHARS_RE.search(resolved_str):
        return True
    try:
        path = JavaURL(resolved_str).getPath()
    except Exception:
        path = resolved_str
    last_segment = path.rstrip("/").split("/")[-1] if path else ""
    if IDENTIFIER_LIST_RE.match(last_segment):
        return True
    return False


def resolve_url(base, link):
    link = link.strip()
    if not link or link.startswith("#") or link.lower().startswith("%23"):
        return None
    if link.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
        return None
    try:
        base_java = JavaURL(base)
        resolved = JavaURL(base_java, link)
        resolved_str = str(resolved)
    except Exception:
        return None
    if _looks_like_garbage_url(resolved_str):
        return None
    return resolved_str


def host_of(url):
    try:
        return str(JavaURL(url).getHost()).lower()
    except Exception:
        return ""


def scheme_of(url):
    try:
        return str(JavaURL(url).getProtocol()).lower()
    except Exception:
        return "http"


def port_of(url):
    try:
        p = JavaURL(url).getPort()
        if p == -1:
            return 443 if scheme_of(url) == "https" else 80
        return p
    except Exception:
        return 80


def path_of(url):
    try:
        p = JavaURL(url).getPath()
        return p if p else "/"
    except Exception:
        return "/"


class RobotsRules(object):
    def __init__(self):
        self.disallow = []
        self.all_disallow = []
        self.allow = []
        self.sitemaps = []

    @staticmethod
    def parse(text):
        rules = RobotsRules()
        relevant = False
        seen_all_disallow = set()
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0]
            if re.match(r"^\s*User-agent\s*:\s*\*\s*$", line, re.IGNORECASE):
                relevant = True
                continue
            if re.match(r"^\s*User-agent\s*:", line, re.IGNORECASE):
                relevant = False
                continue
            m = SITEMAP_RE.match(line)
            if m:
                rules.sitemaps.append(m.group(1).strip())
                continue
            m = DISALLOW_RE.match(line)
            if m:
                val = m.group(1).strip()
                if val:
                    if val not in seen_all_disallow:
                        seen_all_disallow.add(val)
                        rules.all_disallow.append(val)
                    if relevant:
                        rules.disallow.append(val)
                continue
            if not relevant:
                continue
            m = ALLOW_RE.match(line)
            if m:
                val = m.group(1).strip()
                if val:
                    rules.allow.append(val)
        return rules

    def is_allowed(self, path):
        best_allow = -1
        best_disallow = -1
        for rule in self.allow:
            if path.startswith(rule):
                best_allow = max(best_allow, len(rule))
        for rule in self.disallow:
            if path.startswith(rule):
                best_disallow = max(best_disallow, len(rule))
        if best_disallow == -1:
            return True
        return best_allow >= best_disallow


ROBOTS_MODE_PENTEST = "pentest"
ROBOTS_MODE_RESPECT = "respect"
ROBOTS_MODE_IGNORE = "ignore"

REDIRECT_STATUS_CODES = set([301, 302, 303, 307, 308])
DEFAULT_MAX_REDIRECT_HOPS = 5

INHERITED_HEADER_NAMES = ("cookie", "authorization", "x-api-key", "user-agent")
AUTH_HEADER_NAMES = set(["cookie", "authorization", "x-api-key"])

DEFAULT_EXCLUDE_PATHS = [
    "/logout",
    "/signout",
    "/sign-out",
    "/log-out",
    "/logoff",
    "/log_out",
    "/delete",
    "/remove",
    "/deactivate",
    "/unsubscribe",
]

LOGIN_REDIRECT_RE = re.compile(
    r"(?:^|/)(?:login|log-in|log_in|signin|sign-in|sign_in|auth/login|"
    r"sso/login|session/new|oauth/authorize|accounts?/login)(?:/|$|\?|\.)",
    re.IGNORECASE,
)


def parse_custom_headers(text):
    """Parse multiline 'Name: value' header text into an ordered list of pairs."""
    pairs = []
    if not text:
        return pairs
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, val = line.split(":", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            continue
        low = name.lower()
        if low in ("host", "content-length"):
            continue
        pairs.append((name, val))
    return pairs


def format_custom_headers(pairs):
    return "\n".join("{}: {}".format(k, v) for k, v in pairs if k)


def extract_inherited_headers(header_list):
    """Extract Cookie, Authorization, X-API-Key and User-Agent from Burp headers."""
    found = {}
    cookies = []
    for i in range(1, len(header_list)):
        raw = str(header_list[i])
        if ":" not in raw:
            continue
        name, val = raw.split(":", 1)
        name = name.strip()
        val = val.strip()
        low = name.lower()
        if low not in INHERITED_HEADER_NAMES or not val:
            continue
        if low == "cookie":
            cookies.append(val)
        elif low not in found:
            found[low] = (name, val)

    ordered = []
    for key in INHERITED_HEADER_NAMES:
        if key == "cookie" and cookies:
            ordered.append(("Cookie", "; ".join(cookies)))
        elif key in found:
            ordered.append(found[key])
    return ordered


class CookieJar(object):
    """Thread-safe cookie jar seeded from custom headers and updated via Set-Cookie."""

    def __init__(self, initial_cookie_header=None):
        self._lock = threading.Lock()
        self._cookies = {}
        self._order = []
        if initial_cookie_header:
            self.seed_from_header(initial_cookie_header)

    def seed_from_header(self, cookie_header):
        if not cookie_header:
            return
        with self._lock:
            for part in cookie_header.split(";"):
                part = part.strip()
                if not part or "=" not in part:
                    continue
                name, val = part.split("=", 1)
                name = name.strip()
                val = val.strip()
                if not name:
                    continue
                if name not in self._cookies:
                    self._order.append(name)
                self._cookies[name] = val

    def update_from_set_cookies(self, set_cookie_headers):
        if not set_cookie_headers:
            return False
        changed = False
        with self._lock:
            for raw in set_cookie_headers:
                if not raw:
                    continue
                parts = [p.strip() for p in str(raw).split(";") if p.strip()]
                if not parts or "=" not in parts[0]:
                    continue
                name, val = parts[0].split("=", 1)
                name = name.strip()
                val = val.strip()
                if not name:
                    continue

                expired = False
                for attr in parts[1:]:
                    alow = attr.lower()
                    if alow.startswith("max-age="):
                        try:
                            if int(alow.split("=", 1)[1].strip()) <= 0:
                                expired = True
                        except Exception:
                            pass
                    elif alow.startswith("expires="):
                        exp_val = alow.split("=", 1)[1].strip()
                        if "1970" in exp_val or "1969" in exp_val:
                            expired = True

                if expired or (val == "" and any(a.lower().startswith(("expires=", "max-age=")) for a in parts[1:])):
                    if name in self._cookies:
                        del self._cookies[name]
                        if name in self._order:
                            self._order.remove(name)
                        changed = True
                else:
                    if self._cookies.get(name) != val:
                        if name not in self._cookies:
                            self._order.append(name)
                        self._cookies[name] = val
                        changed = True
        return changed

    def as_header(self):
        with self._lock:
            if not self._cookies:
                return ""
            return "; ".join("{}={}".format(k, self._cookies[k]) for k in self._order if k in self._cookies)

    def count(self):
        with self._lock:
            return len(self._cookies)


class SessionWatchdog(object):
    """Detects expired authenticated sessions (consecutive 401/403 or login redirects)."""

    def __init__(self, enabled=True, threshold=5):
        self._enabled = bool(enabled)
        self._threshold = max(1, int(threshold))
        self._lock = threading.Lock()
        self._consecutive = 0
        self._expired = False
        self._reason = None

    @property
    def enabled(self):
        return self._enabled

    @property
    def expired(self):
        with self._lock:
            return self._expired

    @property
    def reason(self):
        with self._lock:
            return self._reason

    @staticmethod
    def _is_login_target(url_or_path):
        if not url_or_path:
            return False
        return bool(LOGIN_REDIRECT_RE.search(url_or_path))

    def observe(self, url, status_code, location=None):
        """Record an HTTP outcome. Returns True when the expiration threshold is tripped."""
        if not self._enabled or status_code is None:
            return False
        code = int(status_code)
        fail_reason = None

        if code in (401, 403):
            fail_reason = "HTTP {}".format(code)
        elif code in REDIRECT_STATUS_CODES and location:
            if self._is_login_target(location) and not self._is_login_target(path_of(url)):
                fail_reason = "redirect to login ({})".format(location)

        with self._lock:
            if self._expired:
                return True
            if fail_reason is not None:
                self._consecutive += 1
                if self._consecutive >= self._threshold:
                    self._expired = True
                    self._reason = "{} consecutive auth failures (last: {})".format(
                        self._consecutive, fail_reason
                    )
                    return True
            elif 200 <= code < 400 and not self._is_login_target(path_of(url)):
                self._consecutive = 0
        return False


class PathExclusionFilter(object):
    """Blocks destructive / logout paths so authenticated crawls don't kill their session."""

    def __init__(self, patterns=None):
        self._patterns = []
        if patterns is None:
            raw_list = list(DEFAULT_EXCLUDE_PATHS)
        elif isinstance(patterns, (list, tuple, set)):
            raw_list = list(patterns)
        else:
            raw_list = [p.strip() for p in re.split(r"[,;\r\n]+", str(patterns)) if p.strip()]
        for item in raw_list:
            norm = str(item).strip().lower()
            if norm:
                self._patterns.append(norm)

    @property
    def patterns(self):
        return list(self._patterns)

    @staticmethod
    def _split_camel_case(text):
        """Turn 'deleteNotify' / 'signOut' into 'delete_notify' / 'sign_out' for clean token matching."""
        s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
        s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
        return s.lower()

    def is_excluded(self, url):
        if not self._patterns or not url:
            return False
        raw_p = path_of(url)
        p = raw_p.lower()
        p_split = self._split_camel_case(raw_p)
        q = ""
        try:
            q_raw = JavaURL(url).getQuery()
            if q_raw is not None:
                q = str(q_raw)
                if q == "null":
                    q = ""
        except Exception:
            if "?" in url:
                q = url.split("?", 1)[1].split("#", 1)[0]
        q_low = q.lower() if q else ""
        q_split = self._split_camel_case(q) if q else ""

        for pat in self._patterns:
            token = pat.strip("/")
            if not token:
                continue
            token_split = token.replace("-", "_")
            # 1. Exact segment or extension match: /logout, /auth/logout, /logout.php, /users/12/delete
            if re.search(r"(?:^|/)" + re.escape(token) + r"(?:/|$|\.)", p):
                return True
            # 2. CamelCase / compound word boundary match: deleteNotify, userDelete, remove_item, signOut, logoutUser
            if re.search(r"(?:^|[/_\-.])" + re.escape(token_split) + r"(?:[/_\-.]|$)", p_split):
                return True
            # 3. Also catch query-based logout/signout/delete triggers like ?action=logout or ?cmd=deleteUser
            if token in ("logout", "signout", "sign-out", "log-out", "logoff", "log_out", "delete", "remove") and q_low:
                if re.search(r"(?:^|&|=)" + re.escape(token) + r"(?:&|$)", q_low):
                    return True
                if re.search(r"(?:^|&|=|_|-)" + re.escape(token_split) + r"(?:&|_|-|$)", q_split):
                    return True
        return False


PASSIVE_API_SEEDS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/graphql",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/manifest.json",
)

CSRF_FIELD_RE = re.compile(
    r"(?:csrf|xsrf|_token|authenticity_token|requestverificationtoken|nonce|antiforgery)",
    re.IGNORECASE,
)

FORM_TAG_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
ATTR_RE = re.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"""
)
INPUT_TAG_RE = re.compile(r"<input\b([^>]*)>", re.IGNORECASE)
SELECT_TAG_RE = re.compile(r"<select\b([^>]*)>(.*?)</select>", re.IGNORECASE | re.DOTALL)
OPTION_TAG_RE = re.compile(r"<option\b([^>]*)>", re.IGNORECASE)
TEXTAREA_TAG_RE = re.compile(r"<textarea\b([^>]*)>(.*?)</textarea>", re.IGNORECASE | re.DOTALL)
BUTTON_TAG_RE = re.compile(r"<button\b([^>]*)>", re.IGNORECASE)
SECURITY_TXT_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
TEMPLATE_PARAM_RE = re.compile(r"\{[^}/]+\}")


def _percent_encode(text):
    out = []
    for ch in str(text):
        code = ord(ch)
        if (65 <= code <= 90) or (97 <= code <= 122) or (48 <= code <= 57) or ch in "-_.~":
            out.append(ch)
        elif ch == " ":
            out.append("+")
        else:
            out.append("%{:02X}".format(code & 0xFF))
    return "".join(out)


def _encode_form_pairs(pairs):
    return "&".join("{}={}".format(_percent_encode(k), _percent_encode(v)) for k, v in pairs if k)


def _dummy_value_for_field(name, field_type, existing_value):
    if existing_value:
        return str(existing_value)
    ft = (field_type or "text").lower()
    nl = (name or "").lower()
    if ft == "hidden":
        return str(existing_value or "")
    if ft == "email" or "email" in nl:
        return "test@example.com"
    if ft in ("number", "range", "tel") or nl in ("id", "page", "limit", "count", "qty", "amount"):
        return "1"
    if ft == "date":
        return "2026-01-01"
    if ft == "url" or "url" in nl:
        return "https://example.com"
    if ft in ("checkbox", "radio"):
        return "1"
    if ft == "password":
        return "TestPass123!"
    return "test"


class FormEntry(object):
    """Represents a discovered HTML form, OpenAPI mutation route, or SPA POST/API endpoint."""

    def __init__(self, entry_id, method, action_url, enctype, fields, source_page,
                 hidden_fields=None, csrf_fields=None, raw_body=None):
        self.entry_id = entry_id
        self.method = (method or "GET").upper()
        self.action_url = action_url
        self.enctype = enctype or "application/x-www-form-urlencoded"
        self.fields = list(fields or [])
        self.source_page = source_page or ""
        self.raw_body = raw_body or ""

        if hidden_fields is not None:
            self.hidden_fields = list(hidden_fields)
        else:
            self.hidden_fields = [f["name"] for f in self.fields if f.get("hidden") and f.get("name")]

        if csrf_fields is not None:
            self.csrf_fields = list(csrf_fields)
        else:
            self.csrf_fields = [
                f["name"] for f in self.fields
                if f.get("name") and CSRF_FIELD_RE.search(f["name"])
            ]

    def dedup_key(self):
        names = tuple(sorted(set(f.get("name", "") for f in self.fields if f.get("name"))))
        return (self.method, self.action_url.split("?")[0], names)

    def build_dummy_pairs(self):
        pairs = []
        for f in self.fields:
            name = f.get("name", "")
            if not name:
                continue
            val = _dummy_value_for_field(name, f.get("type", "text"), f.get("value", ""))
            pairs.append((name, val))
        return pairs

    def encoded_body(self):
        if self.raw_body:
            return self.raw_body
        return _encode_form_pairs(self.build_dummy_pairs())

    def fields_summary(self):
        names = []
        seen = set()
        for f in self.fields:
            n = f.get("name", "")
            if n and n not in seen:
                seen.add(n)
                names.append(n)
        if names:
            return ", ".join(names)
        if self.raw_body:
            preview = self.raw_body.replace("\n", " ").strip()
            return preview[:80] + ("..." if len(preview) > 80 else "")
        return "-"

    def csrf_status_label(self):
        if self.csrf_fields:
            return "CSRF: " + ", ".join(self.csrf_fields)
        if self.hidden_fields:
            return "Hidden: " + ", ".join(self.hidden_fields)
        if self.method in ("POST", "PUT", "PATCH", "DELETE"):
            return "No CSRF"
        return "-"


class FormExtractor(object):
    """Extracts HTML <form> blocks, inputs, hidden fields, and CSRF tokens."""

    @staticmethod
    def _parse_attrs(attr_str):
        attrs = {}
        for m in ATTR_RE.finditer(attr_str or ""):
            k = m.group(1).lower()
            v = m.group(2)
            if v is None:
                v = m.group(3)
            if v is None:
                v = m.group(4)
            attrs[k] = v if v is not None else ""
        return attrs

    @classmethod
    def extract_forms(cls, base_url, html_body):
        forms = []
        if not html_body or "<form" not in html_body.lower():
            return forms

        for fm in FORM_TAG_RE.finditer(html_body):
            f_attrs = cls._parse_attrs(fm.group(1))
            inner = fm.group(2)

            raw_action = f_attrs.get("action", "").strip()
            if raw_action:
                action_url = resolve_url(base_url, raw_action)
                if not action_url:
                    continue
            else:
                action_url = base_url

            method = (f_attrs.get("method", "GET") or "GET").strip().upper()
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                method = "GET"
            enctype = f_attrs.get("enctype", "application/x-www-form-urlencoded").strip()

            fields = []
            for im in INPUT_TAG_RE.finditer(inner):
                ia = cls._parse_attrs(im.group(1))
                name = ia.get("name", "").strip()
                if not name:
                    continue
                ftype = (ia.get("type", "text") or "text").strip().lower()
                val = ia.get("value", "")
                if ftype in ("submit", "button", "reset", "image") and not val:
                    continue
                fields.append({
                    "name": name,
                    "type": ftype,
                    "value": val,
                    "hidden": ftype == "hidden",
                })

            for sm in SELECT_TAG_RE.finditer(inner):
                sa = cls._parse_attrs(sm.group(1))
                name = sa.get("name", "").strip()
                if not name:
                    continue
                opt_val = ""
                for om in OPTION_TAG_RE.finditer(sm.group(2)):
                    oa = cls._parse_attrs(om.group(1))
                    v = oa.get("value", "")
                    if v:
                        opt_val = v
                        break
                fields.append({
                    "name": name,
                    "type": "select",
                    "value": opt_val,
                    "hidden": False,
                })

            for tm in TEXTAREA_TAG_RE.finditer(inner):
                ta = cls._parse_attrs(tm.group(1))
                name = ta.get("name", "").strip()
                if not name:
                    continue
                fields.append({
                    "name": name,
                    "type": "textarea",
                    "value": (tm.group(2) or "").strip(),
                    "hidden": False,
                })

            for bm in BUTTON_TAG_RE.finditer(inner):
                ba = cls._parse_attrs(bm.group(1))
                name = ba.get("name", "").strip()
                if name:
                    fields.append({
                        "name": name,
                        "type": "button",
                        "value": ba.get("value", ""),
                        "hidden": False,
                    })

            # Detect Rails/Laravel/Django _method hidden override
            for fld in fields:
                if fld["hidden"] and fld["name"].lower() in ("_method", "method"):
                    ov = fld["value"].strip().upper()
                    if ov in ("POST", "PUT", "PATCH", "DELETE"):
                        method = ov

            forms.append(FormEntry(
                entry_id=0,
                method=method,
                action_url=action_url,
                enctype=enctype,
                fields=fields,
                source_page=base_url,
            ))
        return forms

    @staticmethod
    def build_get_crawl_url(form_entry):
        if form_entry.method != "GET":
            return None
        base_action = form_entry.action_url.split("#")[0]
        qs = _encode_form_pairs(form_entry.build_dummy_pairs())
        if not qs:
            return base_action
        sep = "&" if "?" in base_action else "?"
        return base_action + sep + qs


class ApiSpecExtractor(object):
    """Extracts endpoints & mutation surface from OpenAPI/Swagger, OIDC, manifest & security.txt."""

    @staticmethod
    def looks_like_spec(url, content_type):
        low_u = (url or "").lower().split("?")[0]
        low_ct = (content_type or "").lower()
        if any(low_u.endswith(s) for s in (
            "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
            "/openid-configuration", "/manifest.json", "/security.txt",
        )):
            return True
        if "json" in low_ct and any(k in low_u for k in ("openapi", "swagger", "api-docs", "openid", "manifest")):
            return True
        return False

    @classmethod
    def extract(cls, url, content_type, body):
        urls = []
        forms = []
        if not body:
            return urls, forms

        low_u = (url or "").lower().split("?")[0]
        if low_u.endswith("/security.txt"):
            for m in SECURITY_TXT_URL_RE.finditer(body):
                resolved = resolve_url(url, m.group(0).rstrip(".,;)"))
                if resolved:
                    urls.append(resolved)
            return urls, forms

        stripped = body.lstrip()
        if not stripped.startswith("{"):
            return urls, forms
        try:
            data = json.loads(stripped)
        except Exception:
            return urls, forms
        if not isinstance(data, dict):
            return urls, forms

        # 1. OpenAPI 3.x / Swagger 2.x
        paths = data.get("paths")
        if isinstance(paths, dict) and ("openapi" in data or "swagger" in data):
            base_url = "{}://{}".format(scheme_of(url), host_of(url))
            servers = data.get("servers")
            if isinstance(servers, list) and servers and isinstance(servers[0], dict):
                s_url = str(servers[0].get("url") or "").strip()
                if s_url:
                    resolved_base = resolve_url(url, s_url)
                    if resolved_base:
                        base_url = resolved_base.rstrip("/")
            elif data.get("basePath"):
                bp = str(data.get("basePath")).strip()
                if bp.startswith("/"):
                    base_url = base_url.rstrip("/") + bp.rstrip("/")

            for raw_path, ops in paths.items():
                if not isinstance(ops, dict):
                    continue
                concrete_path = TEMPLATE_PARAM_RE.sub("1", str(raw_path))
                full_url = resolve_url(base_url.rstrip("/") + "/", concrete_path.lstrip("/"))
                if not full_url:
                    full_url = base_url.rstrip("/") + "/" + concrete_path.lstrip("/")

                for meth, op_def in ops.items():
                    m_up = str(meth).upper()
                    if m_up not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                        continue
                    fields = []
                    if isinstance(op_def, dict):
                        for p in (op_def.get("parameters") or []):
                            if isinstance(p, dict) and p.get("name"):
                                fields.append({
                                    "name": str(p["name"]),
                                    "type": str(p.get("in") or "param"),
                                    "value": "",
                                    "hidden": False,
                                })
                        req_body = op_def.get("requestBody")
                        if isinstance(req_body, dict):
                            content = req_body.get("content") or {}
                            if isinstance(content, dict):
                                for _ct, cdef in content.items():
                                    schema = (cdef or {}).get("schema") if isinstance(cdef, dict) else None
                                    props = schema.get("properties") if isinstance(schema, dict) else None
                                    if isinstance(props, dict):
                                        for pname in props.keys():
                                            fields.append({
                                                "name": str(pname),
                                                "type": "json",
                                                "value": "",
                                                "hidden": False,
                                            })
                    if m_up == "GET":
                        urls.append(full_url)
                    else:
                        forms.append(FormEntry(
                            entry_id=0,
                            method=m_up,
                            action_url=full_url,
                            enctype="application/json",
                            fields=fields,
                            source_page="API Spec: " + url,
                        ))

        # 2. OpenID Connect discovery
        for oidc_key in (
            "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
            "jwks_uri", "registration_endpoint", "introspection_endpoint",
            "revocation_endpoint",
        ):
            val = data.get(oidc_key)
            if val and not isinstance(val, (dict, list)):
                resolved = resolve_url(url, str(val))
                if resolved:
                    urls.append(resolved)

        # 3. Web App Manifest
        for m_key in ("start_url", "scope"):
            val = data.get(m_key)
            if val:
                resolved = resolve_url(url, str(val))
                if resolved:
                    urls.append(resolved)
        icons = data.get("icons")
        if isinstance(icons, list):
            for ic in icons:
                if isinstance(ic, dict) and ic.get("src"):
                    resolved = resolve_url(url, str(ic["src"]))
                    if resolved:
                        urls.append(resolved)

        return urls, forms


class SpaSidecarRunner(object):
    """Launches OxSpaSidecar.py (Python 3 + Playwright) routed through Burp Proxy."""

    def __init__(self, seed_url, proxy_addr, custom_headers, exclude_paths,
                 max_depth, on_request, on_form, on_status):
        self._seed_url = seed_url
        self._proxy_addr = (proxy_addr or "127.0.0.1:8080").strip()
        self._custom_headers = list(custom_headers or [])
        self._exclude_paths = exclude_paths or ""
        self._max_depth = max(1, min(int(max_depth or 2), 3))
        self._on_request = on_request
        self._on_form = on_form
        self._on_status = on_status
        self._proc = None
        self._stop_event = threading.Event()
        self._thread = None

    @staticmethod
    def _find_sidecar_script():
        candidates = []
        try:
            own_dir = os.path.dirname(os.path.abspath(__file__))
            candidates.append(os.path.join(own_dir, "OxSpaSidecar.py"))
        except Exception:
            pass
        candidates.append(os.path.join(os.getcwd(), "OxSpaSidecar.py"))
        for p in candidates:
            if os.path.isfile(p):
                return p
        return candidates[0] if candidates else "OxSpaSidecar.py"

    @staticmethod
    def _find_python_exe():
        for exe in ("python", "python3", "py"):
            try:
                cmd = ArrayList()
                cmd.add(exe)
                if exe == "py":
                    cmd.add("-3")
                cmd.add("--version")
                pb = ProcessBuilder(cmd)
                pb.redirectErrorStream(True)
                p = pb.start()
                code = p.waitFor()
                if code == 0:
                    return [exe, "-3"] if exe == "py" else [exe]
            except Exception:
                continue
        return None

    def start(self):
        self._thread = threading.Thread(target=self._run)
        self._thread.daemon = True
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        proc = self._proc
        if proc is not None:
            try:
                proc.destroy()
            except Exception:
                pass

    def _emit_status(self, level, msg):
        if self._on_status:
            try:
                self._on_status(level, msg)
            except Exception:
                pass

    def _run(self):
        script_path = self._find_sidecar_script()
        if not os.path.isfile(script_path):
            self._emit_status("error", "OxSpaSidecar.py not found at: " + script_path)
            return

        py_cmd = self._find_python_exe()
        if not py_cmd:
            self._emit_status("error", "Python 3 executable not found on PATH for Playwright SPA mode")
            return

        proxy_url = self._proxy_addr
        if proxy_url and "://" not in proxy_url:
            proxy_url = "http://" + proxy_url

        cmd = ArrayList()
        for part in py_cmd:
            cmd.add(part)
        cmd.add("-u")
        cmd.add(script_path)
        cmd.add("--url")
        cmd.add(self._seed_url)
        if proxy_url:
            cmd.add("--proxy")
            cmd.add(proxy_url)
        else:
            cmd.add("--no-proxy")
        if self._exclude_paths:
            cmd.add("--exclude")
            cmd.add(self._exclude_paths)
        cmd.add("--max-depth")
        cmd.add(str(self._max_depth))
        cmd.add("--headers-stdin")

        try:
            pb = ProcessBuilder(cmd)
            pb.redirectErrorStream(True)
            self._proc = pb.start()

            # Write auth headers via stdin so secrets stay off process cmdline
            writer = OutputStreamWriter(self._proc.getOutputStream(), "UTF-8")
            try:
                writer.write(json.dumps(self._custom_headers))
                writer.flush()
            finally:
                writer.close()

            reader = BufferedReader(InputStreamReader(self._proc.getInputStream(), "UTF-8"))
            try:
                line = reader.readLine()
                while line is not None and not self._stop_event.is_set():
                    raw = str(line).strip()
                    if raw.startswith("{"):
                        self._handle_event(raw)
                    elif raw:
                        _log_info("[SPA] " + raw)
                    line = reader.readLine()
            finally:
                reader.close()

            if not self._stop_event.is_set():
                self._proc.waitFor()
        except Exception as e:
            if not self._stop_event.is_set():
                self._emit_status("error", "SPA sidecar launch error: " + str(e))
        finally:
            self._proc = None

    def _handle_event(self, raw_json):
        try:
            ev = json.loads(raw_json)
        except Exception:
            return
        etype = ev.get("event")
        if etype == "request":
            if self._on_request:
                self._on_request(ev)
        elif etype == "form":
            if self._on_form:
                self._on_form(ev)
        elif etype == "waf":
            msg = "WAF/CAPTCHA detected on {} ({})".format(
                ev.get("url", ""), ev.get("vendor", "WAF")
            )
            _log_info("[SPA] " + msg)
            self._emit_status("waf", msg)
        elif etype == "status":
            msg = str(ev.get("message") or "")
            _log_info("[SPA] " + msg)
            self._emit_status("info", msg)
        elif etype == "error":
            msg = str(ev.get("message") or "Unknown SPA error")
            _log_error("[SPA] " + msg)
            self._emit_status("error", msg)
        elif etype == "done":
            msg = "SPA finished ({} pages, {} requests)".format(
                ev.get("pages", 0), ev.get("requests", 0)
            )
            _log_info("[SPA] " + msg)
            self._emit_status("done", msg)


DEFAULT_MAX_PER_PATTERN = 3
SOFT404_PROBE_PATHS = ("/ox_probe_9a7c2f1", "/ox_probe_3b8e1d/sub")
TITLE_TAG_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
DYNAMIC_SCRUB_RE = re.compile(
    r"(?:ox_probe_[0-9a-z]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
    r"\b[0-9a-f]{16,64}\b|\b\d{10,13}\b)",
    re.IGNORECASE,
)
WAF_THROTTLE_HEADERS = ("cf-ray", "cf-mitigated", "x-akamai-transformed", "akamai-grn", "x-datadome", "x-iinfo", "x-cdn")
WAF_THROTTLE_BODY_SIGS = (
    "cloudflare", "attention required", "just a moment", "akamai", "access denied",
    "datadome", "incapsula", "imperva", "too many requests", "rate limit",
    "temporarily unavailable", "request blocked",
)


def query_param_names_of(url):
    """Extract sorted tuple of unique query parameter names for pattern dedup."""
    q = ""
    try:
        q_raw = JavaURL(url).getQuery()
        if q_raw is not None:
            q = str(q_raw)
            if q == "null":
                q = ""
    except Exception:
        if "?" in url:
            q = url.split("?", 1)[1].split("#", 1)[0]
    if not q:
        return ()
    names = set()
    for part in q.split("&"):
        if not part:
            continue
        k = part.split("=", 1)[0].strip().lower()
        if k:
            names.add(k)
    return tuple(sorted(names))


class PatternDeduplicator(object):
    """Query-parameter-aware URL deduplicator with a bounded per-pattern sample cap."""

    def __init__(self, max_per_pattern=DEFAULT_MAX_PER_PATTERN):
        self._max = max(1, int(max_per_pattern))
        self._counts = {}
        self._lock = threading.Lock()

    @staticmethod
    def key_for(url):
        return (
            host_of(url),
            normalize_pattern(path_of(url)),
            query_param_names_of(url),
        )

    def should_skip(self, url):
        key = self.key_for(url)
        with self._lock:
            seen = self._counts.get(key, 0)
            if seen >= self._max:
                return True
            self._counts[key] = seen + 1
            return False

    def count_for(self, url):
        key = self.key_for(url)
        with self._lock:
            return self._counts.get(key, 0)


class Soft404Filter(object):
    """Probes 2 nonexistent URLs to fingerprint Soft-404 / SPA catch-all fallback pages."""

    def __init__(self, seed_url=None):
        self._seed_url = seed_url or ""
        self._fingerprints = []
        self._lock = threading.Lock()

    @staticmethod
    def _extract_title(body):
        if not body:
            return ""
        m = TITLE_TAG_RE.search(body[:8192])
        if not m:
            return ""
        return re.sub(r"\s+", " ", m.group(1)).strip().lower()

    @staticmethod
    def _normalize_body(body, url=None):
        if not body:
            return ""
        sample = body[:32768]
        if url:
            p = path_of(url)
            if p and p != "/":
                sample = sample.replace(p, "")
        sample = DYNAMIC_SCRUB_RE.sub("", sample)
        sample = re.sub(r"\s+", " ", sample).strip().lower()
        return sample

    @classmethod
    def _fingerprint(cls, url, status, content_type, body):
        norm = cls._normalize_body(body, url=url)
        digest = hashlib.sha256(norm.encode("utf-8", "ignore")).hexdigest()
        ct_main = (content_type or "").lower().split(";")[0].strip()
        return {
            "status": int(status),
            "content_type": ct_main,
            "title": cls._extract_title(body),
            "length": len(norm),
            "hash": digest,
        }

    def calibrate(self, origin_base, fetcher, custom_headers=None, cookie_header=None):
        """Probe two nonexistent URLs before crawl starts to record soft-404 baselines."""
        fps = []
        for probe_path in SOFT404_PROBE_PATHS:
            probe_url = origin_base.rstrip("/") + probe_path
            try:
                status, body, headers = fetcher.fetch(
                    probe_url,
                    custom_headers=custom_headers,
                    cookie_header=cookie_header
                )
            except Exception as e:
                _log_error("soft-404 probe {}: {}".format(probe_url, e))
                continue
            if status is None:
                continue
            if 200 <= int(status) < 300 and body:
                ct = (headers or {}).get("content-type", "")
                fp = self._fingerprint(probe_url, status, ct, body)
                fps.append(fp)
        with self._lock:
            self._fingerprints = fps
        if fps:
            _log_info("Soft-404 / SPA catch-all baseline detected ({} probe{} returned 2xx, len~{})".format(
                len(fps), "s" if len(fps) != 1 else "", fps[0]["length"]))
        return len(fps)

    def has_baseline(self):
        with self._lock:
            return bool(self._fingerprints)

    def is_soft_404(self, url, status, content_type, body):
        if status is None or not body:
            return False
        if not (200 <= int(status) < 300):
            return False
        if url == self._seed_url or path_of(url) in ("", "/"):
            return False
        with self._lock:
            fps = list(self._fingerprints)
        if not fps:
            return False

        cand = self._fingerprint(url, status, content_type, body)
        for fp in fps:
            if cand["status"] != fp["status"]:
                continue
            if fp["content_type"] and cand["content_type"] and cand["content_type"] != fp["content_type"]:
                continue
            # 1. Exact normalized body hash match
            if cand["hash"] == fp["hash"]:
                return True
            # 2. Same non-empty HTML <title> + nearly identical normalized size (SPA shell with nonce/meta)
            tol = max(64, int(fp["length"] * 0.03))
            if fp["title"] and cand["title"] == fp["title"] and abs(cand["length"] - fp["length"]) <= tol:
                return True
            # 3. Very short/identical fallback without <title>
            if not fp["title"] and fp["length"] > 0 and abs(cand["length"] - fp["length"]) <= max(16, int(fp["length"] * 0.01)):
                return True
        return False


def parse_retry_after(header_val):
    """Parse RFC 7231 Retry-After header (delta-seconds or HTTP-date) into float seconds."""
    if not header_val:
        return None
    raw = str(header_val).strip()
    if not raw:
        return None
    try:
        sec = float(raw)
        return max(0.5, sec)
    except Exception:
        pass
    try:
        parsed = email_utils.parsedate_tz(raw)
        if parsed is not None:
            target_ts = email_utils.mktime_tz(parsed)
            diff = float(target_ts) - time.time()
            if diff > 0:
                return max(0.5, diff)
    except Exception:
        pass
    return None


class AdaptiveThrottler(object):
    """Thread-safe adaptive pacing with Retry-After, exponential backoff, and jitter."""

    def __init__(self, base_delay=0.5, max_backoff=30.0, jitter_ratio=0.20, on_throttle=None):
        self._base_delay = max(0.0, float(base_delay))
        self._max_backoff = max(5.0, float(max_backoff), self._base_delay * 4.0)
        self._jitter = max(0.0, min(0.5, float(jitter_ratio)))
        self._on_throttle = on_throttle
        self._lock = threading.Lock()
        self._current_delay = self._base_delay
        self._hits = 0
        self._cooldown_until = 0.0

    @property
    def current_delay(self):
        with self._lock:
            return self._current_delay

    @property
    def hits(self):
        with self._lock:
            return self._hits

    @staticmethod
    def detect_throttle(status, headers, body):
        """Return (is_throttled, reason, retry_after_sec)."""
        if status is None:
            return False, None, None
        code = int(status)
        hdrs = dict((str(k).lower(), str(v)) for k, v in (headers or {}).items())
        retry_after = parse_retry_after(hdrs.get("retry-after"))

        if code == 429:
            return True, "HTTP 429 Too Many Requests", retry_after

        if code == 503:
            body_low = (body or "")[:2048].lower()
            has_waf_hdr = any(h in hdrs for h in WAF_THROTTLE_HEADERS)
            has_waf_body = any(sig in body_low for sig in WAF_THROTTLE_BODY_SIGS)
            if retry_after is not None or has_waf_hdr or has_waf_body:
                vendor = "Cloudflare" if ("cf-ray" in hdrs or "cloudflare" in body_low) else (
                    "Akamai" if ("akamai" in body_low or "x-akamai-transformed" in hdrs) else "WAF/Edge"
                )
                return True, "HTTP 503 ({})".format(vendor), retry_after

        if code == 403 and hdrs.get("cf-mitigated", "").lower() == "challenge":
            return True, "HTTP 403 (Cloudflare challenge)", retry_after

        return False, None, None

    def observe(self, status, headers, body):
        """Update backoff state from a response. Returns (throttled, wait_sec, reason)."""
        is_throttled, reason, retry_after = self.detect_throttle(status, headers, body)
        if is_throttled:
            with self._lock:
                self._hits += 1
                exp_wait = min(
                    self._max_backoff,
                    max(self._base_delay, 1.0) * (2 ** min(self._hits - 1, 6))
                )
                wait_sec = exp_wait
                if retry_after is not None:
                    wait_sec = min(self._max_backoff, max(exp_wait, retry_after))
                if self._jitter > 0:
                    wait_sec = wait_sec * random.uniform(1.0 - self._jitter, 1.0 + self._jitter)
                wait_sec = round(min(self._max_backoff, max(0.5, wait_sec)), 2)
                self._current_delay = wait_sec
                self._cooldown_until = max(self._cooldown_until, time.time() + wait_sec)
            if self._on_throttle:
                try:
                    self._on_throttle(wait_sec, reason)
                except Exception:
                    pass
            return True, wait_sec, reason

        if status is not None and 200 <= int(status) < 400:
            with self._lock:
                if self._hits > 0:
                    self._hits = max(0, self._hits - 1)
                if self._current_delay > self._base_delay:
                    self._current_delay = max(self._base_delay, round(self._current_delay * 0.75, 2))
        return False, 0.0, None

    def next_delay(self):
        with self._lock:
            now = time.time()
            cooldown_rem = max(0.0, self._cooldown_until - now)
            base = max(self._current_delay, cooldown_rem)
        if base <= 0.0:
            return 0.0
        if self._jitter > 0 and cooldown_rem <= 0.0:
            return max(0.0, base * random.uniform(1.0 - self._jitter * 0.5, 1.0 + self._jitter * 0.5))
        return base

    def sleep_before_next(self, stop_event):
        delay = self.next_delay()
        if delay <= 0.0:
            return
        deadline = time.time() + delay
        while not stop_event.is_set():
            remaining = deadline - time.time()
            if remaining <= 0.0:
                break
            time.sleep(min(0.2, remaining))


class CrawlEntry(object):
    def __init__(self, entry_id, url, category, is_internal, depth, status_code,
                 content_type, source_page, method="GET", response_length=0, params=None):
        self.entry_id = entry_id
        self.url = url
        self.category = category
        self.is_internal = is_internal
        self.depth = depth
        self.status_code = status_code
        self.content_type = content_type
        self.source_page = source_page
        self.method = (method or "GET").upper()
        self.response_length = int(response_length or 0)
        if params is None:
            pnames = query_param_names_of(url)
            self.params = ", ".join(pnames) if pnames else "-"
        else:
            self.params = str(params) if params else "-"
        self.error_text = None


class HttpFetcher(object):
    def __init__(self, callbacks, helpers):
        self._callbacks = callbacks
        self._helpers = helpers

    def _build_request(self, url, custom_headers=None, cookie_header=None):
        raw_request = self._helpers.buildHttpRequest(JavaURL(url))
        if not custom_headers and not cookie_header:
            return raw_request

        analyzed = self._helpers.analyzeRequest(raw_request)
        headers = list(analyzed.getHeaders())
        body_bytes = raw_request[analyzed.getBodyOffset():]

        def _upsert_header(hdr_list, name, value):
            target_low = name.lower()
            for idx in range(1, len(hdr_list)):
                raw_h = str(hdr_list[idx])
                if ":" in raw_h and raw_h.split(":", 1)[0].strip().lower() == target_low:
                    hdr_list[idx] = "{}: {}".format(name, value)
                    return
            hdr_list.append("{}: {}".format(name, value))

        if custom_headers:
            for name, val in custom_headers:
                if name.lower() in ("host", "content-length", "cookie"):
                    continue
                _upsert_header(headers, name, val)

        if cookie_header:
            _upsert_header(headers, "Cookie", cookie_header)

        return self._helpers.buildHttpMessage(headers, body_bytes)

    def build_custom_request(self, url, method="GET", body="", content_type=None,
                             custom_headers=None, cookie_header=None):
        """Build a full HTTP request with arbitrary method, body, headers & cookies."""
        raw_request = self._build_request(
            url, custom_headers=custom_headers, cookie_header=cookie_header
        )
        m_up = (method or "GET").upper()
        if m_up == "GET" and not body:
            return raw_request

        analyzed = self._helpers.analyzeRequest(raw_request)
        headers = list(analyzed.getHeaders())
        if headers:
            parts = str(headers[0]).split(" ", 1)
            if len(parts) == 2:
                headers[0] = "{} {}".format(m_up, parts[1])

        if content_type:
            found_ct = False
            for idx in range(1, len(headers)):
                raw_h = str(headers[idx])
                if ":" in raw_h and raw_h.split(":", 1)[0].strip().lower() == "content-type":
                    headers[idx] = "Content-Type: {}".format(content_type)
                    found_ct = True
                    break
            if not found_ct:
                headers.append("Content-Type: {}".format(content_type))

        body_bytes = self._helpers.stringToBytes(body) if body else self._helpers.stringToBytes("")
        return self._helpers.buildHttpMessage(headers, body_bytes)

    @staticmethod
    def _extract_response_headers(hlist):
        headers = {}
        set_cookies = []
        for i in range(1, len(hlist)):
            raw_h = str(hlist[i])
            if ":" in raw_h:
                k, v = raw_h.split(":", 1)
                kl = k.strip().lower()
                val = v.strip()
                if kl == "set-cookie":
                    set_cookies.append(val)
                headers[kl] = val
        return headers, set_cookies

    def fetch(self, url, custom_headers=None, cookie_header=None):
        host = host_of(url)
        port = port_of(url)
        https = scheme_of(url) == "https"
        service = self._helpers.buildHttpService(host, port, https)
        request = self._build_request(url, custom_headers=custom_headers, cookie_header=cookie_header)
        result = self._callbacks.makeHttpRequest(service, request)
        if hasattr(result, "getResponse"):
            raw_response = result.getResponse()
        else:
            raw_response = result
        if raw_response is None:
            return None, "", {}
        analyzed = self._helpers.analyzeResponse(raw_response)
        status_code = analyzed.getStatusCode()
        headers, _set_cookies = self._extract_response_headers(analyzed.getHeaders())
        body_bytes = raw_response[analyzed.getBodyOffset():]
        body = self._helpers.bytesToString(body_bytes) if body_bytes else ""
        return status_code, body, headers

    def add_to_site_map(self, http_message):
        """Populate Burp Suite's native Target Site Map with a crawled IHttpRequestResponse."""
        if http_message is None:
            return False
        if not hasattr(self._callbacks, "addToSiteMap"):
            return False
        try:
            self._callbacks.addToSiteMap(http_message)
            return True
        except Exception as e:
            _log_error("addToSiteMap: " + str(e))
            return False

    def fetch_full(self, url, custom_headers=None, cookie_header=None):
        """
        Like fetch(), but also captures the actual outgoing request (method,
        headers, body), Set-Cookie list, IHttpRequestResponse message, response
        length, and timing.
        """
        host = host_of(url)
        port = port_of(url)
        https = scheme_of(url) == "https"
        service = self._helpers.buildHttpService(host, port, https)
        request = self._build_request(url, custom_headers=custom_headers, cookie_header=cookie_header)

        started = time.time()
        result = self._callbacks.makeHttpRequest(service, request)
        elapsed = round(time.time() - started, 3)

        http_message = None
        if hasattr(result, "getResponse"):
            http_message = result
            raw_response = result.getResponse()
            raw_request = result.getRequest() if hasattr(result, "getRequest") else request
        else:
            raw_response = result
            raw_request = request

        req_method  = "GET"
        req_headers = {}
        req_body    = ""
        http_version = "HTTP/1.1"
        try:
            analyzed_req = self._helpers.analyzeRequest(service, raw_request)
            req_method   = str(analyzed_req.getMethod())
            req_hlist    = analyzed_req.getHeaders()
            req_headers  = _parse_header_list(req_hlist)
            http_version = _http_version_of(str(req_hlist[0]) if req_hlist else "")
            req_body_b   = raw_request[analyzed_req.getBodyOffset():]
            req_body     = self._helpers.bytesToString(req_body_b) if req_body_b else ""
        except Exception as e:
            _log_error("analyze outgoing request: " + str(e))

        if raw_response is None:
            return {
                "status": None, "body": "", "headers": {}, "set_cookies": [],
                "req_method": req_method, "req_headers": req_headers,
                "req_body": req_body, "http_version": http_version,
                "elapsed": elapsed, "response_length": 0,
                "http_message": http_message,
            }

        analyzed = self._helpers.analyzeResponse(raw_response)
        status_code = analyzed.getStatusCode()
        headers, set_cookies = self._extract_response_headers(analyzed.getHeaders())
        body_bytes = raw_response[analyzed.getBodyOffset():]
        body = self._helpers.bytesToString(body_bytes) if body_bytes else ""
        resp_len = len(body_bytes) if body_bytes else 0

        return {
            "status": status_code, "body": body, "headers": headers,
            "set_cookies": set_cookies,
            "req_method": req_method, "req_headers": req_headers,
            "req_body": req_body, "http_version": http_version,
            "elapsed": elapsed, "response_length": resp_len,
            "http_message": http_message,
        }


class LinkExtractor(object):
    @staticmethod
    def extract_links(base_url, body):
        links = set()
        for m in LINK_ATTR_RE.finditer(body):
            resolved = resolve_url(base_url, m.group(1))
            if resolved:
                links.add(resolved)
        for m in FORM_ACTION_ATTR_RE.finditer(body):
            resolved = resolve_url(base_url, m.group(1))
            if resolved:
                links.add(resolved)
        for m in CSS_URL_RE.finditer(body):
            resolved = resolve_url(base_url, m.group(1))
            if resolved:
                links.add(resolved)
        for m in META_REFRESH_RE.finditer(body):
            resolved = resolve_url(base_url, m.group(1))
            if resolved:
                links.add(resolved)
        return links


class CrawlManager(object):
    def __init__(self, fetcher, seed_url, worker_count, delay_seconds,
                 max_depth, no_limit, robots_mode, on_entry,
                 on_status, exporter_callback=None, custom_headers=None,
                 exclude_paths=None, max_redirect_hops=DEFAULT_MAX_REDIRECT_HOPS,
                 watchdog_threshold=5, on_cookie_update=None, on_metric=None,
                 auto_api_seeds=True, on_form=None,
                 max_per_pattern=DEFAULT_MAX_PER_PATTERN,
                 enable_soft404=True, on_throttle=None):
        self._fetcher = fetcher
        self._seed_url = seed_url
        self._seed_host = host_of(seed_url)
        self._seed_scheme = scheme_of(seed_url)
        self._seed_port = port_of(seed_url)
        self._worker_count = max(1, worker_count)
        self._delay = max(0.0, delay_seconds)
        self._max_depth = max_depth
        self._no_limit = no_limit
        # Accept either new string modes or legacy bool for safety
        if isinstance(robots_mode, bool):
            self._robots_mode = ROBOTS_MODE_RESPECT if robots_mode else ROBOTS_MODE_IGNORE
        else:
            self._robots_mode = robots_mode or ROBOTS_MODE_PENTEST
        self._on_entry = on_entry
        self._on_status = on_status
        self._exporter_callback = exporter_callback
        self._on_cookie_update = on_cookie_update
        self._on_metric = on_metric
        self._auto_api_seeds = bool(auto_api_seeds)
        self._on_form = on_form
        self._enable_soft404 = bool(enable_soft404)
        self._max_redirect_hops = max(0, int(max_redirect_hops))

        self._custom_headers = list(custom_headers or [])
        initial_cookies = [v for k, v in self._custom_headers if k.lower() == "cookie" and v]
        self._cookie_jar = CookieJar("; ".join(initial_cookies) if initial_cookies else None)
        has_auth = any(k.lower() in AUTH_HEADER_NAMES and v for k, v in self._custom_headers)
        self._watchdog = SessionWatchdog(enabled=has_auth, threshold=watchdog_threshold)
        self._exclusion = PathExclusionFilter(exclude_paths)
        self._dedup = PatternDeduplicator(max_per_pattern=max_per_pattern)
        self._soft404 = Soft404Filter(seed_url=seed_url)
        self._throttler = AdaptiveThrottler(
            base_delay=self._delay,
            max_backoff=30.0,
            jitter_ratio=0.20,
            on_throttle=on_throttle
        )

        self._queue = _queue.Queue()
        self._visited = set()
        self._visited_lock = threading.Lock()
        self._forms_seen = set()
        self._forms_lock = threading.Lock()
        self._form_counter = 0
        self._counter = 0
        self._counter_lock = threading.Lock()
        self._workers = []
        self._stop_event = threading.Event()
        self._robots = RobotsRules()
        self._active = 0
        self._active_lock = threading.Lock()
        self._status_emitted = False
        self._status_lock = threading.Lock()

        self._queue.put((seed_url, 0, None, 0, 0))
        with self._visited_lock:
            self._visited.add(seed_url)

    def _origin_base(self):
        default_port = 443 if self._seed_scheme == "https" else 80
        if self._seed_port and self._seed_port != default_port:
            return "{}://{}:{}".format(self._seed_scheme, self._seed_host, self._seed_port)
        return "{}://{}".format(self._seed_scheme, self._seed_host)

    def _load_passive_api_seeds(self):
        if not self._auto_api_seeds:
            return
        base = self._origin_base()
        queued = 0
        for seed_path in PASSIVE_API_SEEDS:
            seed_url = base + seed_path
            if self._queue_discovered(seed_url, 0, "API Seed", check_pattern=False):
                queued += 1
        if queued:
            _log_info("Queued {} passive API/well-known seeds on {}".format(queued, base))

    def _record_form(self, form_entry):
        if form_entry is None:
            return False
        key = form_entry.dedup_key()
        with self._forms_lock:
            if key in self._forms_seen:
                return False
            self._forms_seen.add(key)
            self._form_counter += 1
            form_entry.entry_id = self._form_counter
        self._emit_metric("form")
        if self._on_form:
            try:
                self._on_form(form_entry)
            except Exception as e:
                _log_error("on_form callback: " + str(e))
        return True

    def _emit_status(self, state):
        with self._status_lock:
            if self._status_emitted:
                return
            self._status_emitted = True
        if self._on_status:
            self._on_status(state)

    def _next_id(self):
        with self._counter_lock:
            self._counter += 1
            return self._counter

    def _current_cookie_header(self):
        return self._cookie_jar.as_header()

    def load_robots(self):
        if self._robots_mode == ROBOTS_MODE_IGNORE:
            return
        try:
            robots_url = "{}://{}/robots.txt".format(
                self._seed_scheme, self._seed_host)
            status, body, _headers = self._fetcher.fetch(
                robots_url,
                custom_headers=self._custom_headers,
                cookie_header=self._current_cookie_header()
            )
            if status and 200 <= status < 300 and body:
                self._robots = RobotsRules.parse(body)
                _log_info("robots.txt loaded (mode={}): {} disallow ({} total), {} allow rules".format(
                    self._robots_mode, len(self._robots.disallow),
                    len(self._robots.all_disallow), len(self._robots.allow)))
                for rule in self._robots.allow:
                    self._queue_robots_path(rule, "robots.txt (Allow)")
                if self._robots_mode == ROBOTS_MODE_PENTEST:
                    for rule in self._robots.all_disallow:
                        self._queue_robots_path(rule, "robots.txt (Disallow)")
        except Exception as e:
            _log_error("robots.txt fetch: " + str(e))

        sitemap_urls = list(self._robots.sitemaps)
        if not sitemap_urls:
            sitemap_urls = ["{}://{}/sitemap.xml".format(
                self._seed_scheme, self._seed_host)]
        try:
            self._load_sitemaps(sitemap_urls)
        except Exception as e:
            _log_error("sitemap load: " + str(e))

    def _queue_robots_path(self, rule, source_label):
        path = rule.split("*")[0].rstrip("$").strip()
        if not path:
            return
        if not path.startswith("/"):
            path = "/" + path
        if path == "/":
            return
        url = "{}://{}{}".format(self._seed_scheme, self._seed_host, path)
        if self._queue_discovered(url, 0, source_label, check_pattern=False):
            _log_info("{} queued: {}".format(source_label, path))

    def _load_sitemaps(self, urls, _seen=None):
        if _seen is None:
            _seen = set()
        for sm_url in urls:
            if self._stop_event.is_set():
                return
            if sm_url in _seen or len(_seen) > 20:
                continue
            _seen.add(sm_url)
            try:
                status, body, _headers = self._fetcher.fetch(
                    sm_url,
                    custom_headers=self._custom_headers,
                    cookie_header=self._current_cookie_header()
                )
            except Exception as e:
                _log_error("sitemap fetch: " + str(e))
                continue
            if not status or status >= 400 or not body:
                continue
            locs = SITEMAP_LOC_RE.findall(body)
            if not locs:
                continue
            if "<sitemapindex" in body.lower():
                _log_info("sitemap index: {} nested sitemaps in {}".format(len(locs), sm_url))
                self._load_sitemaps([l.strip() for l in locs], _seen)
                continue
            _log_info("sitemap.xml: {} URLs found in {}".format(len(locs), sm_url))
            for loc in locs:
                loc = loc.strip()
                if loc:
                    self._queue_discovered(loc, 0, sm_url, check_pattern=False)

    @staticmethod
    def _bare_domain(host):
        if host.startswith("www."):
            return host[4:]
        return host

    def _is_internal(self, url):
        # The seed domain itself AND any of its subdomains count as
        # internal (shop.example.com, api.example.com, ...). Anything else
        # -- a totally different domain like youtube.com, even if it
        # happens to be linked from the target page -- is external.
        host = self._bare_domain(host_of(url))
        seed = self._bare_domain(self._seed_host)
        return host == seed or host.endswith("." + seed)

    def _allowed_by_robots(self, url):
        if self._robots_mode != ROBOTS_MODE_RESPECT or not self._is_internal(url):
            return True
        return self._robots.is_allowed(path_of(url))

    def _should_skip_duplicate(self, url):
        return self._dedup.should_skip(url)

    def _emit_metric(self, kind):
        if self._on_metric:
            try:
                self._on_metric(kind)
            except Exception:
                pass

    def _queue_discovered(self, url, depth, source_page, check_pattern=True, redirect_hops=0):
        if self._is_internal(url) and self._exclusion.is_excluded(url):
            _log_info("Excluded destructive/logout URL skipped: " + url)
            self._emit_metric("excluded")
            return False
        with self._visited_lock:
            if url in self._visited:
                return False
            self._visited.add(url)
        if check_pattern and self._is_internal(url) and self._should_skip_duplicate(url):
            return False
        self._queue.put((url, depth, source_page, redirect_hops, 0))
        return True

    def start(self):
        t = threading.Thread(target=self._start_internal)
        t.daemon = True
        t.start()

    def _start_internal(self):
        if self._enable_soft404 and not self._stop_event.is_set():
            self._soft404.calibrate(
                self._origin_base(),
                self._fetcher,
                custom_headers=self._custom_headers,
                cookie_header=self._current_cookie_header()
            )
        self.load_robots()
        self._load_passive_api_seeds()
        for _i in range(self._worker_count):
            t = threading.Thread(target=self._worker_loop)
            t.daemon = True
            self._workers.append(t)
            t.start()
        t = threading.Thread(target=self._watchdog_loop)
        t.daemon = True
        t.start()

    def stop(self):
        self._stop_event.set()

    def _watchdog_loop(self):
        while not self._stop_event.is_set():
            time.sleep(0.5)
            with self._active_lock:
                active = self._active
            if active == 0 and self._queue.empty():
                time.sleep(1.0)
                with self._active_lock:
                    active = self._active
                if active == 0 and self._queue.empty():
                    self._stop_event.set()
                    self._emit_status("finished")
                    return

    def _worker_loop(self):
        while not self._stop_event.is_set():
            try:
                url, depth, source_page, redirect_hops, retry_count = self._queue.get(timeout=1)
            except _queue.Empty:
                continue
            if self._stop_event.is_set():
                break
            with self._active_lock:
                self._active += 1
            try:
                self._process(url, depth, source_page, redirect_hops, retry_count)
            except Exception as e:
                _log_error("crawl worker: " + str(e))
            finally:
                with self._active_lock:
                    self._active -= 1
                if not self._stop_event.is_set():
                    self._throttler.sleep_before_next(self._stop_event)

    def _process(self, url, depth, source_page, redirect_hops=0, retry_count=0):
        is_internal = self._is_internal(url)

        if not is_internal:
            # External URLs are discovered (linked to) but never actually
            # requested -- no HTTP traffic is sent to third-party hosts.
            # They're only recorded for visibility in the GUI's "External
            # URLs" tab/site tree, and never reach the exporter either.
            entry = CrawlEntry(self._next_id(), url, categorize_url(url),
                               is_internal, depth, None, "", source_page)
            entry.error_text = None
            if self._on_entry:
                self._on_entry(entry)
            return

        if self._exclusion.is_excluded(url):
            _log_info("Excluded destructive/logout URL skipped: " + url)
            return

        if not self._allowed_by_robots(url):
            return

        # Respect any active global WAF/429 cooldown before sending the request
        if self._throttler.hits > 0 and not self._stop_event.is_set():
            self._throttler.sleep_before_next(self._stop_event)
            if self._stop_event.is_set():
                return

        error_text = None
        req_method, req_headers, req_body = "GET", {}, ""
        http_version, elapsed = "HTTP/1.1", None
        set_cookies = []
        http_message = None
        resp_len = 0
        try:
            fetched = self._fetcher.fetch_full(
                url,
                custom_headers=self._custom_headers,
                cookie_header=self._current_cookie_header()
            )
            status       = fetched["status"]
            body         = fetched["body"]
            headers      = fetched["headers"]
            set_cookies  = fetched.get("set_cookies") or []
            req_method   = fetched["req_method"]
            req_headers  = fetched["req_headers"]
            req_body     = fetched["req_body"]
            http_version = fetched["http_version"]
            elapsed      = fetched["elapsed"]
            http_message = fetched.get("http_message")
            resp_len     = fetched.get("response_length")
            if resp_len is None:
                resp_len = len(body) if body else 0
        except Exception as e:
            error_text = str(e)
            _log_error("fetch failed for {}: {}".format(url, error_text))
            status, body, headers = None, "", {}

        # Update dynamic CookieJar from Set-Cookie response headers
        if set_cookies:
            if self._cookie_jar.update_from_set_cookies(set_cookies):
                if self._on_cookie_update:
                    try:
                        self._on_cookie_update(self._cookie_jar.count())
                    except Exception:
                        pass

        content_type = headers.get("content-type", "") if headers else ""
        location = headers.get("location", "").strip() if headers else ""
        category = categorize_url(url)

        # Adaptive 429 / WAF Backoff (respects Retry-After + exponential backoff + jitter)
        throttled, wait_sec, throttle_reason = self._throttler.observe(status, headers, body)
        if throttled:
            _log_info("Rate-limit / WAF detected ({}) on {} -- backoff {:.2f}s".format(
                throttle_reason, url, wait_sec))
            self._emit_metric("throttled")
            if retry_count < 1 and not self._stop_event.is_set():
                self._queue.put((url, depth, source_page, redirect_hops, retry_count + 1))
                return

        # Soft-404 / SPA Catch-All Filter (drops fake 200 OK fallback pages before UI/export/SiteMap)
        if self._enable_soft404 and self._soft404.is_soft_404(url, status, content_type, body):
            _log_info("Soft-404 / SPA catch-all filtered: " + url)
            self._emit_metric("soft404")
            return

        # Feed verified responses natively into Burp Suite's Target Site Map
        if http_message is not None and status is not None:
            if hasattr(self._fetcher, "add_to_site_map"):
                self._fetcher.add_to_site_map(http_message)

        entry = CrawlEntry(
            self._next_id(), url, category, is_internal, depth,
            status, content_type, source_page,
            method=req_method, response_length=resp_len
        )
        entry.error_text = error_text
        if self._on_entry:
            self._on_entry(entry)
        if self._exporter_callback:
            try:
                self._exporter_callback(
                    entry, method=req_method, req_headers=req_headers,
                    req_body=req_body, resp_headers=headers, resp_body=body,
                    http_version=http_version, elapsed=elapsed
                )
            except Exception as e:
                _log_error("exporter callback: " + str(e))

        # Session Watchdog check (consecutive 401/403 or login redirects)
        if self._watchdog.observe(url, status, location=location):
            _log_error("Session Expired -- stopping crawl: {}".format(self._watchdog.reason))
            self._stop_event.set()
            self._emit_status("session_expired:" + str(self._watchdog.reason))
            return

        # 3xx Redirect Following with hop cap and loop protection
        if status in REDIRECT_STATUS_CODES and location:
            # Avoid chasing login redirects during an authenticated crawl
            if self._watchdog.enabled and SessionWatchdog._is_login_target(location):
                _log_info("Skipping login redirect during authenticated crawl: {} -> {}".format(
                    url, location))
            else:
                resolved_loc = resolve_url(url, location)
                if resolved_loc:
                    if redirect_hops >= self._max_redirect_hops:
                        _log_info("Redirect hop limit ({}) reached for {} -> {}".format(
                            self._max_redirect_hops, url, resolved_loc))
                    else:
                        if self._queue_discovered(
                            resolved_loc,
                            depth,
                            url,
                            check_pattern=False,
                            redirect_hops=redirect_hops + 1
                        ):
                            self._emit_metric("redirect")

        if not body:
            return

        # Extract API specs (OpenAPI/Swagger/OIDC/manifest/security.txt) on 2xx responses
        if status and 200 <= int(status) < 300 and ApiSpecExtractor.looks_like_spec(url, content_type):
            try:
                spec_urls, spec_forms = ApiSpecExtractor.extract(url, content_type, body)
                for su in spec_urls:
                    self._queue_discovered(su, depth + 1, "API Spec: " + url, redirect_hops=0)
                for sf in spec_forms:
                    if self._is_internal(sf.action_url) and not self._exclusion.is_excluded(sf.action_url):
                        self._record_form(sf)
            except Exception as e:
                _log_error("api spec extraction: " + str(e))

        # Extract HTML forms (GET -> safe dummy crawl + surface; POST/PUT/PATCH/DELETE -> Forms tab)
        if status and 200 <= int(status) < 300 and ("html" in content_type or category == "Pages"):
            try:
                forms = FormExtractor.extract_forms(url, body)
                for fm in forms:
                    self._record_form(fm)
                    if fm.method == "GET" and (self._no_limit or depth < self._max_depth):
                        get_url = FormExtractor.build_get_crawl_url(fm)
                        if get_url:
                            self._queue_discovered(
                                get_url, depth + 1, "Form (GET): " + url, redirect_hops=0
                            )
            except Exception as e:
                _log_error("form extraction: " + str(e))

        if "html" not in content_type and category != "Pages" and content_type:
            if category not in ("Pages", "Scripts", "CSS"):
                return

        if not self._no_limit and depth >= self._max_depth:
            return

        try:
            links = LinkExtractor.extract_links(url, body)
        except Exception as e:
            _log_error("link extraction: " + str(e))
            return

        for link in links:
            self._queue_discovered(link, depth + 1, url, redirect_hops=0)


THEME = {
    "bg":            Color(0xF1F5F9),
    "surface":       Color(0xFFFFFF),
    "surface_alt":   Color(0xF8FAFC),
    "border":        Color(0xE2E8F0),
    "border_strong": Color(0xCBD5E1),
    "header_bg":     Color(0x0F172A),
    "header_pill":   Color(0x1E293B),
    "table_hdr_bg":  Color(0x0F172A),
    "table_hdr_fg":  Color(0x94A3B8),
    "accent":        Color(0xFF6633),
    "text":          Color(0x0F172A),
    "text_sec":      Color(0x475569),
    "text_muted":    Color(0x64748B),
    "green":         Color(0x10B981),
    "green_dark":    Color(0x059669),
    "red":           Color(0xEF4444),
    "red_dark":      Color(0xDC2626),
    "amber":         Color(0xF59E0B),
    "blue":          Color(0x3B82F6),
    "indigo":        Color(0x6366F1),
    "sel_bg":        Color(0xEFF6FF),
    "sel_fg":        Color(0x1D4ED8),
}


def _color_with_alpha(color, alpha):
    return Color(color.getRed(), color.getGreen(), color.getBlue(), max(0, min(255, int(alpha))))


def _blend_color(color, factor):
    r = max(0, min(255, int(color.getRed() * factor)))
    g = max(0, min(255, int(color.getGreen() * factor)))
    b = max(0, min(255, int(color.getBlue() * factor)))
    return Color(r, g, b)


class RoundedPanel(JPanel):
    """Elevated rounded card container painted with antialiased Java2D borders."""

    def __init__(self, layout=None, bg=None, border_color=None, radius=10):
        if layout is not None:
            JPanel.__init__(self, layout)
        else:
            JPanel.__init__(self)
        self._bg = bg or THEME["surface"]
        self._border_color = border_color or THEME["border"]
        self._radius = radius
        self.setOpaque(False)

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()
        g2.setColor(self._bg)
        g2.fillRoundRect(0, 0, w - 1, h - 1, self._radius, self._radius)
        if self._border_color is not None:
            g2.setColor(self._border_color)
            g2.drawRoundRect(0, 0, w - 1, h - 1, self._radius, self._radius)
        g2.dispose()


class BrandBadge(JPanel):
    """Compact painted Oxsium emblem for the top header bar."""

    def __init__(self, text="Ox", bg=None):
        JPanel.__init__(self)
        self._text = text
        self._bg = bg or THEME["accent"]
        self.setOpaque(False)
        size = Dimension(32, 32)
        self.setPreferredSize(size)
        self.setMinimumSize(size)
        self.setMaximumSize(size)

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()
        g2.setColor(self._bg)
        g2.fillRoundRect(0, 0, w - 1, h - 1, 9, 9)
        g2.setColor(Color(255, 255, 255, 45))
        g2.drawRoundRect(0, 0, w - 1, h - 1, 9, 9)
        g2.setFont(Font("SansSerif", Font.BOLD, 13))
        fm = g2.getFontMetrics()
        tx = (w - fm.stringWidth(self._text)) // 2
        ty = (h - fm.getHeight()) // 2 + fm.getAscent()
        g2.setColor(Color.WHITE)
        g2.drawString(self._text, tx, ty)
        g2.dispose()


class StatusPill(JPanel):
    """Antialiased rounded pill badge with a live painted status dot."""

    def __init__(self, text, dot_color, bg_color=None, fg_color=None, border_color=None):
        JPanel.__init__(self)
        self._text = text
        self._dot_color = dot_color
        self._bg_color = bg_color or THEME["header_pill"]
        self._fg_color = fg_color or Color(0xE2E8F0)
        self._border_color = border_color or Color(0x334155)
        self._font = Font("SansSerif", Font.BOLD, 11)
        self.setOpaque(False)
        self._resize_to_text()

    def _resize_to_text(self):
        fm = self.getFontMetrics(self._font)
        w = max(84, fm.stringWidth(self._text) + 34)
        size = Dimension(w, 26)
        self.setPreferredSize(size)
        self.setMinimumSize(size)
        self.setMaximumSize(Dimension(420, 26))

    def set_state(self, text, dot_color, fg_color=None, border_color=None, bg_color=None):
        self._text = text
        self._dot_color = dot_color
        if fg_color is not None:
            self._fg_color = fg_color
        if border_color is not None:
            self._border_color = border_color
        if bg_color is not None:
            self._bg_color = bg_color
        self._resize_to_text()
        self.revalidate()
        self.repaint()

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()
        g2.setColor(self._bg_color)
        g2.fillRoundRect(0, 0, w - 1, h - 1, h, h)
        g2.setColor(self._border_color)
        g2.drawRoundRect(0, 0, w - 1, h - 1, h, h)

        d = 8
        dx = 10
        dy = (h - d) // 2
        g2.setColor(_color_with_alpha(self._dot_color, 70))
        g2.fillOval(dx - 2, dy - 2, d + 4, d + 4)
        g2.setColor(self._dot_color)
        g2.fillOval(dx, dy, d, d)

        g2.setFont(self._font)
        fm = g2.getFontMetrics()
        ty = (h - fm.getHeight()) // 2 + fm.getAscent()
        g2.setColor(self._fg_color)
        g2.drawString(self._text, dx + d + 8, ty)
        g2.dispose()


class MetricChip(JPanel):
    """Compact KPI chip showing a metric label + tinted count pill."""

    def __init__(self, label, accent_color):
        JPanel.__init__(self, FlowLayout(FlowLayout.LEFT, 6, 3))
        self._accent = accent_color
        self.setOpaque(False)
        self._name_lbl = JLabel(label)
        self._name_lbl.setFont(Font("SansSerif", Font.BOLD, 11))
        self._name_lbl.setForeground(THEME["text_sec"])
        self._val_lbl = JLabel("0")
        self._val_lbl.setFont(Font("Monospaced", Font.BOLD, 12))
        self._val_lbl.setForeground(accent_color)
        self.add(self._name_lbl)
        self.add(self._val_lbl)

    def set_value(self, value):
        self._val_lbl.setText(str(value))

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()
        g2.setColor(_color_with_alpha(self._accent, 20))
        g2.fillRoundRect(0, 0, w - 1, h - 1, 14, 14)
        g2.setColor(_color_with_alpha(self._accent, 80))
        g2.drawRoundRect(0, 0, w - 1, h - 1, 14, 14)
        g2.dispose()


class _ButtonHoverAdapter(MouseAdapter):
    def __init__(self, btn):
        self._btn = btn

    def mouseEntered(self, e):
        self._btn._hovered = True
        self._btn.repaint()

    def mouseExited(self, e):
        self._btn._hovered = False
        self._btn._pressed = False
        self._btn.repaint()

    def mousePressed(self, e):
        self._btn._pressed = True
        self._btn.repaint()

    def mouseReleased(self, e):
        self._btn._pressed = False
        self._btn.repaint()


class ModernButton(JButton):
    """Antialiased rounded Swing button with hover, press and disabled states."""

    def __init__(self, text, bg=None, fg=None, outline=False, border_color=None,
                 height=32, font_size=12, radius=8, pad_x=16):
        self._btn_ready = False
        self._height = height
        self._pad_x = pad_x
        JButton.__init__(self, text)
        self._bg = bg or THEME["surface"]
        self._fg = fg or (THEME["text"] if outline else Color.WHITE)
        self._outline = outline
        self._border_color = border_color or (THEME["border_strong"] if outline else bg)
        self._radius = radius
        self._hovered = False
        self._pressed = False
        self.setFont(Font("SansSerif", Font.BOLD, font_size))
        self.setFocusPainted(False)
        self.setContentAreaFilled(False)
        self.setBorderPainted(False)
        self.setOpaque(False)
        self.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR))
        self._btn_ready = True
        self._fit_button_size(text)
        self.addMouseListener(_ButtonHoverAdapter(self))

    def _fit_button_size(self, text):
        try:
            fm = self.getFontMetrics(self.getFont())
            w = max(72, fm.stringWidth(text or "") + self._pad_x * 2)
            size = Dimension(w, self._height)
            self.setPreferredSize(size)
            self.setMinimumSize(size)
            self.setMaximumSize(Dimension(w + 40, self._height))
        except Exception:
            pass

    def setText(self, text):
        JButton.setText(self, text)
        if getattr(self, "_btn_ready", False):
            self._fit_button_size(text)
            self.revalidate()
            self.repaint()

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()
        enabled = self.isEnabled()

        if self._outline:
            if not enabled:
                fill = THEME["surface_alt"]
                border = THEME["border"]
                fg = THEME["text_muted"]
            elif self._pressed:
                fill = Color(0xE2E8F0)
                border = self._border_color
                fg = self._fg
            elif self._hovered:
                fill = THEME["surface_alt"]
                border = _blend_color(self._border_color, 0.85)
                fg = self._fg
            else:
                fill = self._bg
                border = self._border_color
                fg = self._fg
        else:
            if not enabled:
                fill = _color_with_alpha(self._bg, 95)
                border = _color_with_alpha(self._bg, 95)
                fg = Color(255, 255, 255, 210)
            elif self._pressed:
                fill = _blend_color(self._bg, 0.84)
                border = fill
                fg = self._fg
            elif self._hovered:
                fill = _blend_color(self._bg, 0.92)
                border = fill
                fg = self._fg
            else:
                fill = self._bg
                border = fill
                fg = self._fg

        g2.setColor(fill)
        g2.fillRoundRect(0, 0, w - 1, h - 1, self._radius, self._radius)
        if border is not None:
            g2.setColor(border)
            g2.drawRoundRect(0, 0, w - 1, h - 1, self._radius, self._radius)

        g2.setFont(self.getFont())
        fm = g2.getFontMetrics()
        text = self.getText() or ""
        tx = (w - fm.stringWidth(text)) // 2
        ty = (h - fm.getHeight()) // 2 + fm.getAscent()
        g2.setColor(fg)
        g2.drawString(text, tx, ty)
        g2.dispose()


class _FocusBorderAdapter(FocusAdapter):
    def __init__(self, target_comp, pad_v=5, pad_h=9):
        self._comp = target_comp
        self._pad_v = pad_v
        self._pad_h = pad_h

    def focusGained(self, e):
        self._comp.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(THEME["accent"], 1),
            BorderFactory.createEmptyBorder(self._pad_v, self._pad_h, self._pad_v, self._pad_h)
        ))

    def focusLost(self, e):
        self._comp.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(THEME["border_strong"], 1),
            BorderFactory.createEmptyBorder(self._pad_v, self._pad_h, self._pad_v, self._pad_h)
        ))


class _LiveDocListener(DocumentListener):
    def __init__(self, callback):
        self._cb = callback

    def insertUpdate(self, e):
        self._cb()

    def removeUpdate(self, e):
        self._cb()

    def changedUpdate(self, e):
        self._cb()


class _TablePopupListener(MouseAdapter):
    def __init__(self, table, menu_builder):
        self._table = table
        self._menu_builder = menu_builder

    def _maybe_show(self, e):
        if not e.isPopupTrigger():
            return
        row = self._table.rowAtPoint(e.getPoint())
        if row >= 0 and not self._table.isRowSelected(row):
            self._table.setRowSelectionInterval(row, row)
        menu = self._menu_builder(self._table)
        if menu is not None:
            menu.show(e.getComponent(), e.getX(), e.getY())

    def mousePressed(self, e):
        self._maybe_show(e)

    def mouseReleased(self, e):
        self._maybe_show(e)


class _ResultsRowFilter(RowFilter):
    def __init__(self, query_text, cat_filter, status_filter, cat_col, status_col, search_cols):
        self._query = (query_text or "").strip().lower()
        self._cat = cat_filter
        self._status = status_filter
        self._cat_col = cat_col
        self._status_col = status_col
        self._search_cols = search_cols

    def include(self, entry):
        if self._cat and self._cat != "All Categories":
            val = str(entry.getValue(self._cat_col) or "")
            if val != self._cat:
                return False
        if self._status and self._status != "All Status":
            raw_s = str(entry.getValue(self._status_col) or "")
            try:
                code = int(raw_s)
            except Exception:
                code = -1
            if self._status == "2xx" and not (200 <= code < 300):
                return False
            elif self._status == "3xx" and not (300 <= code < 400):
                return False
            elif self._status == "4xx" and not (400 <= code < 500):
                return False
            elif self._status == "5xx" and not (500 <= code < 600):
                return False
            elif self._status == "Errors" and code >= 0:
                return False
        if self._query:
            matched = False
            for c in self._search_cols:
                v = str(entry.getValue(c) or "").lower()
                if self._query in v:
                    matched = True
                    break
            if not matched:
                return False
        return True


class ReadOnlyTableModel(DefaultTableModel):
    def isCellEditable(self, row, col):
        return False


class PillCellRenderer(DefaultTableCellRenderer):
    """Paints a clean rounded tinted pill inside a table cell."""

    def __init__(self, color_resolver):
        DefaultTableCellRenderer.__init__(self)
        self._resolve = color_resolver
        self._pill_color = THEME["text_muted"]
        self._pill_text = ""
        self._row_selected = False
        self._row_bg = THEME["surface"]

    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, col):
        self._pill_text = str(value) if value is not None else "-"
        self._pill_color = self._resolve(self._pill_text)
        self._row_selected = isSelected
        if isSelected:
            self._row_bg = THEME["sel_bg"]
        else:
            self._row_bg = THEME["surface"] if row % 2 == 0 else THEME["surface_alt"]
        self.setOpaque(False)
        return self

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()

        g2.setColor(self._row_bg)
        g2.fillRect(0, 0, w, h)

        text = self._pill_text
        font = Font("SansSerif", Font.BOLD, 10)
        g2.setFont(font)
        fm = g2.getFontMetrics()
        pw = min(w - 10, max(36, fm.stringWidth(text) + 14))
        ph = min(h - 6, 20)
        px = (w - pw) // 2
        py = (h - ph) // 2

        fill = _color_with_alpha(self._pill_color, 36 if self._row_selected else 26)
        border = _color_with_alpha(self._pill_color, 130)
        g2.setColor(fill)
        g2.fillRoundRect(px, py, pw, ph, ph, ph)
        g2.setColor(border)
        g2.drawRoundRect(px, py, pw, ph, ph, ph)

        tx = (w - fm.stringWidth(text)) // 2
        ty = (h - fm.getHeight()) // 2 + fm.getAscent()
        g2.setColor(self._pill_color)
        g2.drawString(text, tx, ty)
        g2.dispose()


def _resolve_category_color(val):
    return CATEGORY_COLORS.get(str(val), THEME["text_muted"])


def _resolve_status_color(val):
    try:
        code = int(str(val))
        if 200 <= code < 300:
            return THEME["green_dark"]
        if 300 <= code < 400:
            return THEME["blue"]
        if 400 <= code < 500:
            return Color(0xD97706)
        if 500 <= code < 600:
            return THEME["red_dark"]
    except Exception:
        if str(val).startswith("ERR"):
            return THEME["red_dark"]
    return THEME["text_muted"]


class CategoryCellRenderer(PillCellRenderer):
    def __init__(self):
        PillCellRenderer.__init__(self, _resolve_category_color)


class StatusCellRenderer(PillCellRenderer):
    def __init__(self):
        PillCellRenderer.__init__(self, _resolve_status_color)


def _resolve_method_color(val):
    m = str(val).upper()
    if m == "GET":
        return THEME["green_dark"]
    if m == "POST":
        return THEME["blue"]
    if m in ("PUT", "PATCH"):
        return Color(0xD97706)
    if m == "DELETE":
        return THEME["red_dark"]
    return THEME["text_muted"]


def _resolve_csrf_color(val):
    s = str(val)
    if s.startswith("CSRF:"):
        return THEME["green_dark"]
    if s == "No CSRF":
        return THEME["red_dark"]
    if s.startswith("Hidden:"):
        return Color(0xD97706)
    return THEME["text_muted"]


class MethodCellRenderer(PillCellRenderer):
    def __init__(self):
        PillCellRenderer.__init__(self, _resolve_method_color)


class CsrfCellRenderer(PillCellRenderer):
    def __init__(self):
        PillCellRenderer.__init__(self, _resolve_csrf_color)


class AlternatingRowRenderer(DefaultTableCellRenderer):
    def __init__(self, align=SwingConstants.LEFT, muted=False):
        DefaultTableCellRenderer.__init__(self)
        self._align = align
        self._muted = muted

    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, col):
        c = DefaultTableCellRenderer.getTableCellRendererComponent(
            self, table, value, isSelected, hasFocus, row, col)
        self.setHorizontalAlignment(self._align)
        self.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 8))
        if isSelected:
            c.setBackground(THEME["sel_bg"])
            c.setForeground(THEME["sel_fg"])
        else:
            c.setBackground(THEME["surface"] if row % 2 == 0 else THEME["surface_alt"])
            c.setForeground(THEME["text_muted"] if self._muted else THEME["text"])
        return c


class SiteTreeNodeData(object):
    def __init__(self, name, is_folder):
        self.name = name
        self.is_folder = is_folder
        self.category = None
        self.full_url = None

    def sort_key(self):
        return (0 if self.is_folder else 1, self.name.lower())

    def __str__(self):
        return self.name


class SiteTreeNode(DefaultMutableTreeNode):
    def __init__(self, data):
        DefaultMutableTreeNode.__init__(self, data)
        self.node_data = data

    def toString(self):
        data = self.node_data
        if isinstance(data, SiteTreeNodeData):
            if data.is_folder and data.category:
                return data.name + "  (page: " + data.category + ")"
            return data.name
        return str(data)


class TreeCategoryRenderer(DefaultTreeCellRenderer):
    FOLDER_COLOR = Color(0x334155)

    def __init__(self):
        DefaultTreeCellRenderer.__init__(self)
        self.setBackgroundNonSelectionColor(THEME["surface"])
        self.setBackgroundSelectionColor(THEME["sel_bg"])
        self.setTextSelectionColor(THEME["sel_fg"])
        self.setBorderSelectionColor(THEME["sel_bg"])

    def getTreeCellRendererComponent(self, tree, value, selected, expanded,
                                     leaf, row, hasFocus):
        c = DefaultTreeCellRenderer.getTreeCellRendererComponent(
            self, tree, value, selected, expanded, leaf, row, hasFocus)
        data = getattr(value, "node_data", None)
        if data is None and hasattr(value, "getUserObject"):
            data = value.getUserObject()
        if isinstance(data, SiteTreeNodeData):
            if data.is_folder:
                self.setFont(self.getFont().deriveFont(Font.BOLD))
                if not selected:
                    self.setForeground(self.FOLDER_COLOR)
                if data.category:
                    self.setText(data.name + "  (" + data.category + ")")
                else:
                    self.setText(data.name)
            else:
                self.setFont(self.getFont().deriveFont(Font.PLAIN))
                self.setText(data.name)
                if not selected and data.category:
                    self.setForeground(CATEGORY_COLORS.get(data.category, THEME["text_muted"]))
        elif not selected:
            self.setForeground(THEME["text"])
        return c


class ChipToggle(JToggleButton):
    def __init__(self, text, color, extra_width=0):
        JToggleButton.__init__(self, text)
        self._color = color
        self.setFont(Font("SansSerif", Font.BOLD, 10))
        self.setFocusPainted(False)
        self.setContentAreaFilled(False)
        self.setBorderPainted(False)
        self.setOpaque(False)
        self.setMargin(Insets(0, 0, 0, 0))
        self.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR))
        fm = self.getFontMetrics(self.getFont())
        size = Dimension(fm.stringWidth(text) + 32 + extra_width, 24)
        self.setPreferredSize(size)
        self.setMinimumSize(size)
        self.setMaximumSize(size)

    def paintComponent(self, g):
        g2 = g.create()
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                            RenderingHints.VALUE_ANTIALIAS_ON)
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                            RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        w = self.getWidth()
        h = self.getHeight()
        base = self._color
        selected = self.isSelected()
        enabled = self.isEnabled()
        alpha = 255 if enabled else 130

        if selected:
            fill = Color(base.getRed(), base.getGreen(), base.getBlue(), 34 if enabled else 20)
            border = Color(base.getRed(), base.getGreen(), base.getBlue(), alpha)
            fg = border
        else:
            fill = Color(0xF8, 0xF9, 0xFA, alpha)
            border = Color(0xCE, 0xD4, 0xDA, alpha)
            fg = Color(0x86, 0x8E, 0x96, alpha)

        g2.setColor(fill)
        g2.fillRoundRect(0, 0, w - 1, h - 1, h, h)
        g2.setColor(border)
        g2.drawRoundRect(0, 0, w - 1, h - 1, h, h)

        d = 8
        dx = 10
        dy = (h - d) // 2
        if selected:
            g2.setColor(fg)
            g2.fillOval(dx, dy, d, d)
        else:
            g2.setColor(border)
            g2.drawOval(dx, dy, d - 1, d - 1)

        g2.setFont(self.getFont())
        fm = g2.getFontMetrics()
        ty = (h - fm.getHeight()) // 2 + fm.getAscent()
        g2.setColor(fg)
        g2.drawString(self.getText(), dx + d + 6, ty)
        g2.dispose()


# Must match BRIDGE_ATTR in oxburp.py (OxBurp) exactly -- this is the shared
# attribute name the two independently-loaded Jython extensions use to find
# each other inside the same Burp instance, with no network hop involved.
_BRIDGE_ATTR = "_oxsium_burp_exporter_bridge"


class BurpExporterBridge(object):
    """
    Looks up the running OxBurp extension inside this same Burp
    instance and, if it is loaded and Started, hands it completed
    request/response pairs captured by the crawler so they get written into
    OxBurp's JSON output in arrival order and shown in its Captured
    Requests table -- exactly like proxy traffic does.
    """
    def __init__(self, callbacks):
        self._callbacks = callbacks
        self._warned_missing = False

    def _find_extender(self):
        try:
            try:
                import __builtin__ as _builtins
            except ImportError:
                import builtins as _builtins
            return getattr(_builtins, _BRIDGE_ATTR, None)
        except Exception:
            return None

    def forward(self, entry, method, req_headers, req_body,
                resp_headers, resp_body, http_version, elapsed):
        extender = self._find_extender()
        if extender is None:
            if not self._warned_missing:
                self._warned_missing = True
                _log_info("OxBurp not loaded/started yet -- "
                          "forwarded traffic will resume once it is.")
            return False

        push = getattr(extender, "push_external_entry", None)
        if push is None:
            return False
        try:
            accepted = bool(push(
                source="OxCrawler",
                method=method or "GET",
                url=entry.url,
                headers=req_headers or {},
                body=req_body or "",
                http_version=http_version or "HTTP/1.1",
                status_code=entry.status_code,
                resp_headers=resp_headers or {},
                resp_body=resp_body or "",
                content_type=entry.content_type or "",
                elapsed=elapsed
            ))
            if accepted:
                self._warned_missing = False
            return accepted
        except Exception as e:
            _log_error("OxBurp forward: " + str(e))
            return False


class BurpExtender(IBurpExtender, ITab, IContextMenuFactory):

    URL_MIN_WIDTH = 460

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._fetcher = HttpFetcher(callbacks, self._helpers)
        self._exporter_bridge = BurpExporterBridge(callbacks)
        self._manager = None
        self._spa_runner = None
        self._running = False
        self._locked = []
        self._root_node = None
        self._tree_model = None
        self._category_nodes = {}
        self._excluded_count = 0
        self._redirect_count = 0
        self._soft404_count = 0
        self._form_records = []
        self._form_dedup_keys = set()
        self._spa_seen_urls = set()
        self._config_visible = True
        self._internal_sorter = None
        self._external_sorter = None
        self._forms_sorter = None

        callbacks.setExtensionName("OxCrawler")
        self._build_ui()
        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)
        callbacks.printOutput("OxCrawler loaded.")

    def getTabCaption(self):
        return "OxCrawler"

    def getUiComponent(self):
        return self._root

    def createMenuItems(self, invocation):
        items = ArrayList()
        selected = invocation.getSelectedMessages()
        if not selected:
            return items
        item = JMenuItem("Send to OxCrawler")
        item.addActionListener(lambda e, inv=invocation: self._on_send_to_oxcrawler(inv))
        items.add(item)
        return items

    def _on_send_to_oxcrawler(self, invocation):
        try:
            messages = invocation.getSelectedMessages()
            if not messages:
                return
            message_info = messages[0]
            analyzed = self._helpers.analyzeRequest(message_info)
            url = str(analyzed.getUrl())
            inherited = extract_inherited_headers(analyzed.getHeaders())
            headers_text = format_custom_headers(inherited)

            def _apply():
                self._seed_field.setText(url)
                self._headers_area.setText(headers_text)
                self._headers_area.setCaretPosition(0)
                self._update_headers_badge()
            SwingUtilities.invokeLater(_apply)

            if inherited:
                names = ", ".join(k for k, _v in inherited)
                _log_info("Send to OxCrawler: {} (inherited headers: {})".format(url, names))
            else:
                _log_info("Send to OxCrawler: {} (no auth/session headers found)".format(url))
        except Exception as e:
            _log_error("send to oxcrawler: " + str(e))

    def _lbl(self, text, bold=False, size=12, color=None):
        l = JLabel(text)
        l.setFont(Font("SansSerif", Font.BOLD if bold else Font.PLAIN, size))
        l.setForeground(color if color else THEME["text"])
        return l

    def _field(self, text, cols, mono=False):
        f = JTextField(text, cols)
        f.setFont(Font("Monospaced" if mono else "SansSerif", Font.PLAIN, 12))
        f.setBackground(THEME["surface_alt"])
        f.setForeground(THEME["text"])
        f.setCaretColor(THEME["accent"])
        f.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(THEME["border_strong"], 1),
            BorderFactory.createEmptyBorder(5, 9, 5, 9)
        ))
        f.addFocusListener(_FocusBorderAdapter(f, pad_v=5, pad_h=9))
        return f

    def _style_spinner(self, spinner, width=72, height=28):
        spinner.setPreferredSize(Dimension(width, height))
        spinner.setBorder(BorderFactory.createLineBorder(THEME["border_strong"], 1))
        try:
            editor = spinner.getEditor()
            if hasattr(editor, "getTextField"):
                tf = editor.getTextField()
                tf.setBackground(THEME["surface_alt"])
                tf.setForeground(THEME["text"])
                tf.setFont(Font("SansSerif", Font.PLAIN, 12))
        except Exception:
            pass
        return spinner

    def _style_combo(self, combo, height=30):
        combo.setFont(Font("SansSerif", Font.PLAIN, 12))
        combo.setBackground(THEME["surface_alt"])
        combo.setForeground(THEME["text"])
        combo.setPreferredSize(Dimension(combo.getPreferredSize().width, height))
        return combo

    def _section_card(self, title, subtitle=None, right_widget=None):
        card = RoundedPanel(BorderLayout(0, 10), bg=THEME["surface"],
                            border_color=THEME["border"], radius=10)
        card.setBorder(BorderFactory.createEmptyBorder(12, 16, 14, 16))

        hdr = JPanel(BorderLayout(8, 0))
        hdr.setOpaque(False)
        hdr.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(0, 0, 1, 0, THEME["border"]),
            BorderFactory.createEmptyBorder(0, 0, 8, 0)
        ))

        left = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        left.setOpaque(False)
        accent_bar = JPanel()
        accent_bar.setBackground(THEME["accent"])
        accent_bar.setPreferredSize(Dimension(3, 14))
        left.add(accent_bar)
        left.add(self._lbl(title.upper(), bold=True, size=11, color=THEME["text"]))
        if subtitle:
            left.add(self._lbl(subtitle, bold=False, size=11, color=THEME["text_muted"]))
        hdr.add(left, BorderLayout.WEST)

        if right_widget is not None:
            hdr.add(right_widget, BorderLayout.EAST)

        body = JPanel(GridBagLayout())
        body.setOpaque(False)

        card.add(hdr, BorderLayout.NORTH)
        card.add(body, BorderLayout.CENTER)
        return card, body

    def _build_ui(self):
        self._C_GREEN = THEME["green"]
        self._C_RED = THEME["red"]
        self._C_AMBER = THEME["amber"]

        self._root = JPanel(BorderLayout())
        self._root.setBackground(THEME["bg"])

        # Top obsidian header bar
        header = JPanel(BorderLayout())
        header.setBackground(THEME["header_bg"])
        header.setPreferredSize(Dimension(0, 60))
        header.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Color(0x1E293B)))

        left_header = JPanel(FlowLayout(FlowLayout.LEFT, 12, 0))
        left_header.setOpaque(False)
        left_header.setBorder(BorderFactory.createEmptyBorder(11, 16, 11, 0))
        left_header.add(BrandBadge("Ox", THEME["accent"]))

        title_stack = JPanel(BorderLayout(0, 2))
        title_stack.setOpaque(False)

        title_row = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0))
        title_row.setOpaque(False)
        title_row.add(self._lbl("OxCrawler", bold=True, size=15, color=Color.WHITE))
        title_row.add(Box.createHorizontalStrut(8))
        title_row.add(self._lbl("PENTEST CRAWLER", bold=True, size=10, color=THEME["accent"]))
        title_stack.add(title_row, BorderLayout.NORTH)

        sub_lbl = self._lbl(
            "Authenticated Discovery, Redirect & Session Watchdog Engine",
            size=11, color=THEME["table_hdr_fg"]
        )
        title_stack.add(sub_lbl, BorderLayout.SOUTH)
        left_header.add(title_stack)

        right_header = JPanel(FlowLayout(FlowLayout.RIGHT, 10, 0))
        right_header.setOpaque(False)
        right_header.setBorder(BorderFactory.createEmptyBorder(17, 0, 12, 16))

        self._session_pill = StatusPill(
            "Unauthenticated",
            THEME["text_muted"],
            bg_color=THEME["header_pill"],
            fg_color=Color(0xCBD5E1),
            border_color=Color(0x334155)
        )
        self._status_pill = StatusPill(
            "Idle",
            THEME["text_muted"],
            bg_color=THEME["header_pill"],
            fg_color=Color(0xE2E8F0),
            border_color=Color(0x334155)
        )
        self._toggle_cfg_btn = ModernButton(
            "Hide Config",
            bg=THEME["header_pill"],
            fg=Color(0xCBD5E1),
            outline=True,
            border_color=Color(0x334155),
            height=26,
            font_size=11,
            radius=13,
            pad_x=12
        )
        self._toggle_cfg_btn.addActionListener(lambda e: self._toggle_config_visibility())

        right_header.add(self._session_pill)
        right_header.add(self._status_pill)
        right_header.add(self._toggle_cfg_btn)

        header.add(left_header, BorderLayout.WEST)
        header.add(right_header, BorderLayout.EAST)
        self._root.add(header, BorderLayout.NORTH)

        # Main workspace container
        centre = JPanel(BorderLayout(0, 10))
        centre.setBackground(THEME["bg"])
        centre.setBorder(BorderFactory.createEmptyBorder(12, 16, 10, 16))

        top_stack = JPanel(BorderLayout(0, 10))
        top_stack.setOpaque(False)
        self._config_panel = self._build_config()
        top_stack.add(self._config_panel, BorderLayout.CENTER)
        top_stack.add(self._build_action_bar(), BorderLayout.SOUTH)

        centre.add(top_stack, BorderLayout.NORTH)
        centre.add(self._build_results(), BorderLayout.CENTER)
        self._root.add(centre, BorderLayout.CENTER)

        # Bottom compact telemetry footer
        bar = JPanel(BorderLayout())
        bar.setBackground(THEME["surface"])
        bar.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(1, 0, 0, 0, THEME["border"]),
            BorderFactory.createEmptyBorder(6, 16, 6, 16)
        ))

        bar_left = JPanel(FlowLayout(FlowLayout.LEFT, 10, 0))
        bar_left.setOpaque(False)
        self._footer_target_lbl = self._lbl("Target: none", bold=True, size=11, color=THEME["text_sec"])
        self._footer_status_lbl = self._lbl("Ready", size=11, color=THEME["text_muted"])
        bar_left.add(self._footer_target_lbl)
        bar_left.add(self._lbl("|", size=11, color=THEME["border_strong"]))
        bar_left.add(self._footer_status_lbl)

        bar_right = JPanel(FlowLayout(FlowLayout.RIGHT, 8, 0))
        bar_right.setOpaque(False)
        bar_right.add(self._lbl(
            "Tip: Right-click any Burp request -> 'Send to OxCrawler' to inherit URL + Auth headers",
            size=11, color=THEME["text_muted"]
        ))

        bar.add(bar_left, BorderLayout.WEST)
        bar.add(bar_right, BorderLayout.EAST)
        self._root.add(bar, BorderLayout.SOUTH)

    def _toggle_config_visibility(self):
        self._config_visible = not self._config_visible
        self._config_panel.setVisible(self._config_visible)
        self._toggle_cfg_btn.setText("Hide Config" if self._config_visible else "Show Config")
        self._root.revalidate()
        self._root.repaint()

    def _form_row(self, panel, y, label, component, trailing=None, top_pad=4):
        g = GridBagConstraints()
        g.gridy = y
        g.anchor = GridBagConstraints.WEST
        g.insets = Insets(top_pad, 0, 4, 10)

        g.gridx = 0
        g.gridwidth = 1
        lbl = self._lbl(label, bold=True, size=11, color=THEME["text_sec"])
        lbl.setPreferredSize(Dimension(98, 26))
        panel.add(lbl, g)

        g.gridx = 1
        g.weightx = 1.0
        g.fill = GridBagConstraints.HORIZONTAL
        if trailing is not None:
            g.gridwidth = 1
            g.insets = Insets(top_pad, 0, 4, 8)
            panel.add(component, g)

            g.gridx = 2
            g.gridwidth = 1
            g.weightx = 0.0
            g.fill = GridBagConstraints.NONE
            g.insets = Insets(top_pad, 0, 4, 0)
            panel.add(trailing, g)
        else:
            g.gridwidth = 2
            g.insets = Insets(top_pad, 0, 4, 0)
            panel.add(component, g)

    def _build_config(self):
        wrapper = JPanel(GridBagLayout())
        wrapper.setOpaque(False)
        oc = GridBagConstraints()
        oc.fill = GridBagConstraints.BOTH
        oc.weighty = 1.0

        # Card 1: Target & Scope
        c1w, c1 = self._section_card("Target & Scope", "seed, robots & safety rules")

        self._seed_field = self._field("https://example.com/", 32, mono=True)
        self._form_row(c1, 0, "Seed URL", self._seed_field)

        self._robots_modes = [
            ("Pentest Mode (Queue Disallow)", ROBOTS_MODE_PENTEST),
            ("Respect rules (Standard)", ROBOTS_MODE_RESPECT),
            ("Ignore robots.txt", ROBOTS_MODE_IGNORE),
        ]
        self._robots_combo = self._style_combo(
            JComboBox([label for label, _mode in self._robots_modes])
        )
        self._robots_combo.setSelectedIndex(0)
        self._form_row(c1, 1, "Robots.txt", self._robots_combo)

        self._exclude_field = self._field(", ".join(DEFAULT_EXCLUDE_PATHS), 28, mono=True)
        self._exclude_field.setToolTipText("Comma-separated destructive/logout paths to skip")
        self._reset_excl_btn = ModernButton(
            "Reset", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=28, font_size=11, radius=6, pad_x=10
        )
        self._reset_excl_btn.setToolTipText("Restore default logout/destructive exclusion paths")
        self._reset_excl_btn.addActionListener(
            lambda e: self._exclude_field.setText(", ".join(DEFAULT_EXCLUDE_PATHS))
        )
        self._form_row(c1, 2, "Exclude Paths", self._exclude_field, trailing=self._reset_excl_btn)

        opts_row = JPanel(FlowLayout(FlowLayout.LEFT, 10, 0))
        opts_row.setOpaque(False)
        self._export_check = JCheckBox("Forward to OxBurp", True)
        self._export_check.setFont(Font("SansSerif", Font.PLAIN, 12))
        self._export_check.setForeground(THEME["text"])
        self._export_check.setOpaque(False)
        self._export_check.setFocusPainted(False)
        self._api_seeds_check = JCheckBox("Auto-seed API specs", True)
        self._api_seeds_check.setFont(Font("SansSerif", Font.PLAIN, 12))
        self._api_seeds_check.setForeground(THEME["text"])
        self._api_seeds_check.setOpaque(False)
        self._api_seeds_check.setFocusPainted(False)
        self._api_seeds_check.setToolTipText(
            "Automatically probe /openapi.json, /swagger.json, /v3/api-docs, "
            "/graphql, /.well-known/security.txt, /.well-known/openid-configuration, /manifest.json"
        )
        opts_row.add(self._export_check)
        opts_row.add(self._api_seeds_check)
        self._form_row(c1, 3, "Discovery", opts_row, top_pad=6)

        fill1 = GridBagConstraints()
        fill1.gridx, fill1.gridy, fill1.gridwidth, fill1.weighty = 0, 4, 3, 1.0
        c1.add(Box.createGlue(), fill1)

        oc.gridx = 0
        oc.weightx = 0.50
        oc.insets = Insets(0, 0, 0, 10)
        wrapper.add(c1w, oc)

        # Card 2: Engine & Authentication
        hdr_tools = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 0))
        hdr_tools.setOpaque(False)
        self._headers_badge_lbl = self._lbl("0 headers", bold=True, size=10, color=THEME["text_muted"])
        self._clear_hdrs_btn = ModernButton(
            "Clear Headers", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=22, font_size=10, radius=6, pad_x=8
        )
        self._clear_hdrs_btn.addActionListener(lambda e: self._clear_custom_headers())
        hdr_tools.add(self._headers_badge_lbl)
        hdr_tools.add(self._clear_hdrs_btn)

        c2w, c2 = self._section_card("Engine & Auth", "concurrency, depth & session", right_widget=hdr_tools)

        mode_row = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        mode_row.setOpaque(False)
        self._single_radio = JRadioButton("Single", True)
        self._multi_radio = JRadioButton("Multi")
        for rb in (self._single_radio, self._multi_radio):
            rb.setFont(Font("SansSerif", Font.PLAIN, 12))
            rb.setOpaque(False)
            rb.setForeground(THEME["text"])
            rb.setFocusPainted(False)
        mode_group = ButtonGroup()
        mode_group.add(self._single_radio)
        mode_group.add(self._multi_radio)
        mode_row.add(self._single_radio)
        mode_row.add(self._multi_radio)
        self._crawl_count_spinner = self._style_spinner(JSpinner(SpinnerNumberModel(5, 2, 50, 1)), 60, 26)
        self._crawl_count_spinner.setEnabled(False)
        mode_row.add(self._crawl_count_spinner)
        mode_row.add(self._lbl("workers", size=11, color=THEME["text_muted"]))

        def _toggle_multi(e):
            self._crawl_count_spinner.setEnabled(self._multi_radio.isSelected())
        self._single_radio.addActionListener(_toggle_multi)
        self._multi_radio.addActionListener(_toggle_multi)
        self._form_row(c2, 0, "Concurrency", mode_row)

        limits_row = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        limits_row.setOpaque(False)
        self._delay_spinner = self._style_spinner(JSpinner(SpinnerNumberModel(0.5, 0.0, 60.0, 0.1)), 66, 26)
        limits_row.add(self._delay_spinner)
        limits_row.add(self._lbl("s delay", size=11, color=THEME["text_muted"]))
        limits_row.add(Box.createHorizontalStrut(6))
        self._depth_spinner = self._style_spinner(JSpinner(SpinnerNumberModel(3, 1, 100, 1)), 58, 26)
        limits_row.add(self._depth_spinner)
        limits_row.add(self._lbl("max depth", size=11, color=THEME["text_muted"]))
        self._no_limit_check = JCheckBox("Unlimited")
        self._no_limit_check.setFont(Font("SansSerif", Font.PLAIN, 12))
        self._no_limit_check.setForeground(THEME["text"])
        self._no_limit_check.setOpaque(False)
        self._no_limit_check.setFocusPainted(False)

        def _toggle_depth(e):
            self._depth_spinner.setEnabled(not self._no_limit_check.isSelected())
        self._no_limit_check.addActionListener(_toggle_depth)
        limits_row.add(self._no_limit_check)
        self._form_row(c2, 1, "Pacing & Depth", limits_row)

        spa_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        spa_row.setOpaque(False)
        self._spa_check = JCheckBox("Playwright SPA Mode", False)
        self._spa_check.setFont(Font("SansSerif", Font.PLAIN, 12))
        self._spa_check.setForeground(THEME["text"])
        self._spa_check.setOpaque(False)
        self._spa_check.setFocusPainted(False)
        self._spa_check.setToolTipText(
            "Launch Python 3 Playwright Chromium through Burp Proxy to render SPAs, "
            "click interactive controls, and capture XHR/Fetch/GraphQL traffic"
        )
        self._spa_proxy_field = self._field("127.0.0.1:8080", 15, mono=True)
        self._spa_proxy_field.setToolTipText("Burp Proxy address for Playwright (--proxy-server)")
        self._spa_proxy_field.setEnabled(False)

        def _toggle_spa(e):
            self._spa_proxy_field.setEnabled(self._spa_check.isSelected())
        self._spa_check.addActionListener(_toggle_spa)
        spa_row.add(self._spa_check)
        spa_row.add(self._lbl("Proxy:", size=11, color=THEME["text_muted"]))
        spa_row.add(self._spa_proxy_field)
        self._form_row(c2, 2, "SPA Engine", spa_row)

        self._headers_area = JTextArea(3, 30)
        self._headers_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._headers_area.setBackground(THEME["surface_alt"])
        self._headers_area.setForeground(THEME["text"])
        self._headers_area.setCaretColor(THEME["accent"])
        self._headers_area.setLineWrap(False)
        self._headers_area.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6))
        self._headers_area.setToolTipText(
            "One header per line (auto-filled by 'Send to OxCrawler'): "
            "Cookie, Authorization, X-API-Key, User-Agent"
        )
        self._headers_area.getDocument().addDocumentListener(
            _LiveDocListener(self._update_headers_badge)
        )
        headers_scroll = JScrollPane(self._headers_area)
        headers_scroll.setBorder(BorderFactory.createLineBorder(THEME["border_strong"], 1))
        headers_scroll.setPreferredSize(Dimension(280, 56))
        self._headers_area.addFocusListener(_FocusBorderAdapter(headers_scroll, pad_v=0, pad_h=0))
        self._form_row(c2, 3, "Custom Headers", headers_scroll, top_pad=4)

        fill2 = GridBagConstraints()
        fill2.gridx, fill2.gridy, fill2.gridwidth, fill2.weighty = 0, 4, 3, 1.0
        c2.add(Box.createGlue(), fill2)

        oc.gridx = 1
        oc.weightx = 0.50
        oc.insets = Insets(0, 0, 0, 0)
        wrapper.add(c2w, oc)

        self._locked.extend([
            self._seed_field, self._robots_combo, self._exclude_field,
            self._reset_excl_btn, self._export_check, self._api_seeds_check,
            self._spa_check, self._spa_proxy_field, self._headers_area,
            self._clear_hdrs_btn, self._single_radio, self._multi_radio,
            self._crawl_count_spinner, self._delay_spinner,
            self._depth_spinner, self._no_limit_check
        ])

        return wrapper

    def _build_action_bar(self):
        bar = RoundedPanel(BorderLayout(12, 0), bg=THEME["surface"],
                           border_color=THEME["border"], radius=10)
        bar.setBorder(BorderFactory.createEmptyBorder(8, 14, 8, 14))

        left = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        left.setOpaque(False)

        self._start_btn = ModernButton(
            "Start Crawl", bg=THEME["green_dark"], fg=Color.WHITE,
            height=34, font_size=12, radius=8, pad_x=18
        )
        self._start_btn.addActionListener(lambda e: self._start())

        self._stop_btn = ModernButton(
            "Stop", bg=THEME["red_dark"], fg=Color.WHITE,
            height=34, font_size=12, radius=8, pad_x=16
        )
        self._stop_btn.setEnabled(False)
        self._stop_btn.addActionListener(lambda e: self._stop())

        self._clear_btn = ModernButton(
            "Clear Results", bg=THEME["surface"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=34, font_size=12, radius=8, pad_x=14
        )
        self._clear_btn.addActionListener(lambda e: self._clear())

        left.add(self._start_btn)
        left.add(self._stop_btn)
        left.add(self._clear_btn)

        right = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 3))
        right.setOpaque(False)
        self._chip_internal = MetricChip("Internal", THEME["blue"])
        self._chip_external = MetricChip("External", THEME["text_sec"])
        self._chip_forms = MetricChip("Forms", THEME["accent"])
        self._chip_soft404 = MetricChip("Soft-404", Color(0x7C3AED))
        self._chip_excluded = MetricChip("Excluded", Color(0xD97706))
        self._chip_redirects = MetricChip("Redirects", THEME["indigo"])
        right.add(self._chip_internal)
        right.add(self._chip_external)
        right.add(self._chip_forms)
        right.add(self._chip_soft404)
        right.add(self._chip_excluded)
        right.add(self._chip_redirects)

        bar.add(left, BorderLayout.WEST)
        bar.add(right, BorderLayout.EAST)
        return bar

    def _clear_custom_headers(self):
        self._headers_area.setText("")
        self._update_headers_badge()

    def _update_headers_badge(self):
        pairs = parse_custom_headers(self._headers_area.getText())
        n = len(pairs)
        has_auth = any(k.lower() in AUTH_HEADER_NAMES and v for k, v in pairs)
        if n == 0:
            self._headers_badge_lbl.setText("0 headers")
            self._headers_badge_lbl.setForeground(THEME["text_muted"])
        elif has_auth:
            self._headers_badge_lbl.setText("{} header{} (Auth)".format(n, "s" if n != 1 else ""))
            self._headers_badge_lbl.setForeground(THEME["green_dark"])
        else:
            self._headers_badge_lbl.setText("{} header{}".format(n, "s" if n != 1 else ""))
            self._headers_badge_lbl.setForeground(THEME["blue"])

    def _make_url_table(self, cols, col_widths, url_col, source_col):
        model = ReadOnlyTableModel(cols, 0)
        table = JTable(model)
        table.setFont(Font("Monospaced", Font.PLAIN, 12))
        table.setRowHeight(28)
        table.setGridColor(THEME["border"])
        table.setShowHorizontalLines(True)
        table.setShowVerticalLines(False)
        table.setIntercellSpacing(Dimension(0, 1))
        table.setSelectionBackground(THEME["sel_bg"])
        table.setSelectionForeground(THEME["sel_fg"])
        table.setBackground(THEME["surface"])
        table.setForeground(THEME["text"])
        table.setFillsViewportHeight(True)

        sorter = TableRowSorter(model)
        table.setRowSorter(sorter)

        hdr = table.getTableHeader()
        hdr.setFont(Font("SansSerif", Font.BOLD, 11))
        hdr.setBackground(THEME["table_hdr_bg"])
        hdr.setForeground(THEME["table_hdr_fg"])
        hdr.setBorder(BorderFactory.createEmptyBorder())
        hdr.setReorderingAllowed(False)
        hdr.setPreferredSize(Dimension(0, 32))

        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF)

        for i, w in enumerate(col_widths):
            col = table.getColumnModel().getColumn(i)
            col.setMinWidth(32)
            col.setPreferredWidth(w)
            col.setWidth(w)
            col.setMaxWidth(4000)

        left_renderer = AlternatingRowRenderer(SwingConstants.LEFT, muted=False)
        center_renderer = AlternatingRowRenderer(SwingConstants.CENTER, muted=True)
        right_muted = AlternatingRowRenderer(SwingConstants.RIGHT, muted=True)
        muted_left = AlternatingRowRenderer(SwingConstants.LEFT, muted=True)

        for idx in range(len(cols)):
            cname = cols[idx]
            if cname in ("#", "Depth"):
                table.getColumnModel().getColumn(idx).setCellRenderer(center_renderer)
            elif cname == "Length":
                table.getColumnModel().getColumn(idx).setCellRenderer(right_muted)
            elif idx == source_col or cname == "Params":
                table.getColumnModel().getColumn(idx).setCellRenderer(muted_left)
            else:
                table.getColumnModel().getColumn(idx).setCellRenderer(left_renderer)

        table.addMouseListener(_TablePopupListener(
            table, lambda tbl, ucol=url_col: self._build_table_popup(tbl, ucol)
        ))

        scroll = JScrollPane(table)
        scroll.setBorder(BorderFactory.createLineBorder(THEME["border"], 1))
        scroll.getViewport().setBackground(THEME["surface"])
        return table, model, sorter, scroll

    def _collect_table_rows(self, table, selected_only=False):
        model = table.getModel()
        col_names = [model.getColumnName(c) for c in range(model.getColumnCount())]
        records = []
        if selected_only:
            row_indices = [table.convertRowIndexToModel(r) for r in table.getSelectedRows()]
        else:
            row_indices = range(model.getRowCount())
        for mr in row_indices:
            rec = {}
            for c, cname in enumerate(col_names):
                key = cname.lower().replace(" ", "_")
                rec[key] = model.getValueAt(mr, c)
            records.append(rec)
        return records

    def _export_data_dialog(self, fmt, urls=None, records=None, default_name="oxcrawler_endpoints"):
        fc = JFileChooser()
        ext = "txt" if fmt == "txt" else "json"
        fc.setDialogTitle("Export {} (.{})".format("URLs" if fmt == "txt" else "Endpoints", ext))
        fc.setFileFilter(FileNameExtensionFilter(
            "Text files (*.txt)" if fmt == "txt" else "JSON files (*.json)", [ext]
        ))
        fc.setSelectedFile(None)
        if fc.showSaveDialog(self._root) != JFileChooser.APPROVE_OPTION:
            return
        path = str(fc.getSelectedFile().getAbsolutePath())
        if not path.lower().endswith("." + ext):
            path = path + "." + ext
        try:
            f = open(path, "w")
            try:
                if fmt == "txt":
                    lines = [str(u) for u in (urls or []) if u]
                    f.write("\n".join(lines) + ("\n" if lines else ""))
                else:
                    f.write(json.dumps(records or [], ensure_ascii=True, indent=2) + "\n")
            finally:
                f.close()
            count = len(urls or []) if fmt == "txt" else len(records or [])
            self._footer_status_lbl.setText("Exported {} item{} -> {}".format(
                count, "s" if count != 1 else "", os.path.basename(path)))
            self._footer_status_lbl.setForeground(THEME["green_dark"])
            _log_info("Exported {} {} items to {}".format(count, fmt.upper(), path))
        except Exception as e:
            _log_error("export {}: {}".format(fmt, e))
            self._footer_status_lbl.setText("Export failed: " + str(e))
            self._footer_status_lbl.setForeground(THEME["red_dark"])

    def _export_active_tab(self, fmt):
        idx = self._results_tabs.getSelectedIndex()
        if idx == 1:
            recs = self._collect_table_rows(self._external_table, selected_only=False)
            urls = [r.get("url") for r in recs if r.get("url")]
            self._export_data_dialog(fmt, urls=urls, records=recs)
        elif idx == 2:
            recs = []
            urls = []
            for fm in self._form_records:
                urls.append(fm.action_url)
                recs.append({
                    "id": fm.entry_id,
                    "method": fm.method,
                    "action_url": fm.action_url,
                    "enctype": fm.enctype,
                    "fields": fm.fields,
                    "hidden_fields": fm.hidden_fields,
                    "csrf_fields": fm.csrf_fields,
                    "encoded_body": fm.encoded_body(),
                    "source_page": fm.source_page,
                })
            self._export_data_dialog(fmt, urls=urls, records=recs)
        else:
            recs = self._collect_table_rows(self._internal_table, selected_only=False)
            urls = [r.get("url") for r in recs if r.get("url")]
            self._export_data_dialog(fmt, urls=urls, records=recs)

    def _build_table_popup(self, table, url_col):
        rows = table.getSelectedRows()
        if not rows or len(rows) == 0:
            return None
        urls = []
        for view_row in rows:
            model_row = table.convertRowIndexToModel(view_row)
            val = table.getModel().getValueAt(model_row, url_col)
            if val:
                urls.append(str(val))
        if not urls:
            return None

        menu = JPopupMenu()
        first_url = urls[0]

        repeater_item = JMenuItem("Send to Repeater")
        repeater_item.addActionListener(lambda e, u=first_url: self._send_url_to_repeater(u))
        menu.add(repeater_item)

        intruder_item = JMenuItem("Send to Intruder")
        intruder_item.addActionListener(lambda e, u=first_url: self._send_url_to_intruder(u))
        menu.add(intruder_item)

        menu.addSeparator()

        copy_item = JMenuItem("Copy URL" + ("s ({})".format(len(urls)) if len(urls) > 1 else ""))
        copy_item.addActionListener(lambda e, u=list(urls): self._copy_to_clipboard("\n".join(u)))
        menu.add(copy_item)

        seed_item = JMenuItem("Use as Seed URL")
        seed_item.addActionListener(lambda e, u=first_url: self._seed_field.setText(u))
        menu.add(seed_item)

        menu.addSeparator()

        exp_txt = JMenuItem("Export {} URLs (.txt)".format("Selected" if len(urls) > 1 else "All"))
        exp_txt.addActionListener(
            lambda e, tbl=table, sel=(len(urls) > 1), u=list(urls):
                self._export_data_dialog(
                    "txt",
                    urls=u if sel else [r.get("url") for r in self._collect_table_rows(tbl, False) if r.get("url")]
                )
        )
        menu.add(exp_txt)

        exp_json = JMenuItem("Export {} Endpoints (.json)".format("Selected" if len(urls) > 1 else "All"))
        exp_json.addActionListener(
            lambda e, tbl=table, sel=(len(urls) > 1):
                self._export_data_dialog("json", records=self._collect_table_rows(tbl, sel))
        )
        menu.add(exp_json)

        return menu

    def _copy_to_clipboard(self, text):
        try:
            cb = Toolkit.getDefaultToolkit().getSystemClipboard()
            cb.setContents(StringSelection(text), None)
        except Exception as e:
            _log_error("copy to clipboard: " + str(e))

    def _current_auth_headers_and_cookie(self):
        custom_headers = parse_custom_headers(self._headers_area.getText())
        if self._manager is not None:
            cookie_hdr = self._manager._current_cookie_header()
        else:
            initial_cookies = [v for k, v in custom_headers if k.lower() == "cookie" and v]
            cookie_hdr = "; ".join(initial_cookies) if initial_cookies else ""
        return custom_headers, cookie_hdr

    def _send_url_to_repeater(self, url):
        try:
            host = host_of(url)
            port = port_of(url)
            https = scheme_of(url) == "https"
            custom_headers, cookie_hdr = self._current_auth_headers_and_cookie()
            raw_req = self._fetcher._build_request(
                url, custom_headers=custom_headers, cookie_header=cookie_hdr
            )
            self._callbacks.sendToRepeater(host, port, https, raw_req, "OxCrawler")
            _log_info("Sent to Repeater: " + url)
        except Exception as e:
            _log_error("send to repeater: " + str(e))

    def _send_url_to_intruder(self, url):
        try:
            host = host_of(url)
            port = port_of(url)
            https = scheme_of(url) == "https"
            custom_headers, cookie_hdr = self._current_auth_headers_and_cookie()
            raw_req = self._fetcher._build_request(
                url, custom_headers=custom_headers, cookie_header=cookie_hdr
            )
            self._callbacks.sendToIntruder(host, port, https, raw_req)
            _log_info("Sent to Intruder: " + url)
        except Exception as e:
            _log_error("send to intruder: " + str(e))

    def _build_forms_popup(self, table):
        rows = table.getSelectedRows()
        if not rows or len(rows) == 0:
            return None
        model_row = table.convertRowIndexToModel(rows[0])
        if model_row < 0 or model_row >= len(self._form_records):
            return None
        form = self._form_records[model_row]

        menu = JPopupMenu()

        rep_item = JMenuItem("Send Form to Repeater ({})".format(form.method))
        rep_item.addActionListener(lambda e, fm=form: self._send_form_to_tool(fm, "repeater"))
        menu.add(rep_item)

        intr_item = JMenuItem("Send Form to Intruder ({})".format(form.method))
        intr_item.addActionListener(lambda e, fm=form: self._send_form_to_tool(fm, "intruder"))
        menu.add(intr_item)

        menu.addSeparator()

        copy_url = JMenuItem("Copy Action URL")
        copy_url.addActionListener(lambda e, u=form.action_url: self._copy_to_clipboard(u))
        menu.add(copy_url)

        body_str = form.encoded_body()
        if body_str:
            copy_body = JMenuItem("Copy Form Body / Params")
            copy_body.addActionListener(lambda e, b=body_str: self._copy_to_clipboard(b))
            menu.add(copy_body)

        menu.addSeparator()

        exp_json = JMenuItem("Export Forms (.json)")
        exp_json.addActionListener(lambda e: self._export_active_tab("json"))
        menu.add(exp_json)

        return menu

    def _send_form_to_tool(self, form, target_tool):
        try:
            target_url = form.action_url
            body = ""
            content_type = None
            if form.method == "GET":
                built = FormExtractor.build_get_crawl_url(form)
                if built:
                    target_url = built
            else:
                body = form.encoded_body()
                content_type = form.enctype or "application/x-www-form-urlencoded"

            host = host_of(target_url)
            port = port_of(target_url)
            https = scheme_of(target_url) == "https"
            custom_headers, cookie_hdr = self._current_auth_headers_and_cookie()

            raw_req = self._fetcher.build_custom_request(
                target_url,
                method=form.method,
                body=body,
                content_type=content_type,
                custom_headers=custom_headers,
                cookie_header=cookie_hdr
            )
            if target_tool == "intruder":
                self._callbacks.sendToIntruder(host, port, https, raw_req)
                _log_info("Sent {} form to Intruder: {}".format(form.method, target_url))
            else:
                self._callbacks.sendToRepeater(host, port, https, raw_req, "OxCrawler Form")
                _log_info("Sent {} form to Repeater: {}".format(form.method, target_url))
        except Exception as e:
            _log_error("send form to {}: {}".format(target_tool, e))

    def _apply_table_filters(self):
        query = self._search_field.getText()
        cat = str(self._cat_filter_combo.getSelectedItem())
        status = str(self._status_filter_combo.getSelectedItem())
        if self._internal_sorter is not None:
            self._internal_sorter.setRowFilter(
                _ResultsRowFilter(query, cat, status, cat_col=2, status_col=3, search_cols=(1, 3, 6, 7, 8))
            )
        if self._external_sorter is not None:
            self._external_sorter.setRowFilter(
                _ResultsRowFilter(query, cat, status, cat_col=2, status_col=3, search_cols=(1, 3, 5, 6, 7, 8))
            )
        if self._forms_sorter is not None:
            self._forms_sorter.setRowFilter(
                _ResultsRowFilter(query, "All Categories", "All Status", cat_col=1, status_col=1, search_cols=(1, 2, 3, 4, 5))
            )

    def _reset_table_filters(self):
        self._search_field.setText("")
        self._cat_filter_combo.setSelectedIndex(0)
        self._status_filter_combo.setSelectedIndex(0)
        self._apply_table_filters()

    def _expand_all_tree(self):
        i = 0
        while i < self._tree.getRowCount():
            self._tree.expandRow(i)
            i += 1

    def _collapse_all_tree(self):
        i = self._tree.getRowCount() - 1
        while i >= 1:
            self._tree.collapseRow(i)
            i -= 1

    def _build_results(self):
        card = RoundedPanel(BorderLayout(0, 8), bg=THEME["surface"],
                            border_color=THEME["border"], radius=10)
        card.setBorder(BorderFactory.createEmptyBorder(10, 12, 12, 12))

        # Live filter toolbar
        toolbar = JPanel(BorderLayout(10, 0))
        toolbar.setOpaque(False)

        filter_left = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        filter_left.setOpaque(False)
        filter_left.add(self._lbl("Filter", bold=True, size=11, color=THEME["text_sec"]))
        self._search_field = self._field("", 26, mono=False)
        self._search_field.setToolTipText("Live filter by URL, host, status code, or source page")
        self._search_field.getDocument().addDocumentListener(
            _LiveDocListener(self._apply_table_filters)
        )
        filter_left.add(self._search_field)

        cat_options = ["All Categories", "Pages", "Scripts", "CSS", "Documents", "Images", "Fonts", "Media", "Other"]
        self._cat_filter_combo = self._style_combo(JComboBox(cat_options), height=28)
        self._cat_filter_combo.addActionListener(lambda e: self._apply_table_filters())
        filter_left.add(self._cat_filter_combo)

        status_options = ["All Status", "2xx", "3xx", "4xx", "5xx", "Errors"]
        self._status_filter_combo = self._style_combo(JComboBox(status_options), height=28)
        self._status_filter_combo.addActionListener(lambda e: self._apply_table_filters())
        filter_left.add(self._status_filter_combo)

        reset_flt_btn = ModernButton(
            "Reset", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=28, font_size=11, radius=6, pad_x=10
        )
        reset_flt_btn.addActionListener(lambda e: self._reset_table_filters())
        filter_left.add(reset_flt_btn)

        toolbar.add(filter_left, BorderLayout.WEST)

        export_right = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 0))
        export_right.setOpaque(False)
        exp_txt_btn = ModernButton(
            "Export .txt", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=28, font_size=11, radius=6, pad_x=10
        )
        exp_txt_btn.setToolTipText("Export URLs from the active tab as plain text (.txt)")
        exp_txt_btn.addActionListener(lambda e: self._export_active_tab("txt"))

        exp_json_btn = ModernButton(
            "Export .json", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=28, font_size=11, radius=6, pad_x=10
        )
        exp_json_btn.setToolTipText("Export structured endpoints / forms from the active tab (.json)")
        exp_json_btn.addActionListener(lambda e: self._export_active_tab("json"))

        export_right.add(exp_txt_btn)
        export_right.add(exp_json_btn)
        toolbar.add(export_right, BorderLayout.EAST)

        card.add(toolbar, BorderLayout.NORTH)

        # Tabs
        self._results_tabs = JTabbedPane()
        self._results_tabs.setFont(Font("SansSerif", Font.BOLD, 12))
        self._results_tabs.setBackground(THEME["surface"])
        self._results_tabs.setForeground(THEME["text"])

        internal_cols = ["#", "Method", "Category", "Status", "Length", "Depth", "Params", "URL", "Source Page"]
        internal_widths = [44, 68, 88, 68, 72, 50, 125, 420, 220]
        self._internal_table, self._internal_model, self._internal_sorter, internal_scroll = \
            self._make_url_table(internal_cols, internal_widths, url_col=7, source_col=8)
        self._internal_table.getColumnModel().getColumn(1).setCellRenderer(MethodCellRenderer())
        self._internal_table.getColumnModel().getColumn(2).setCellRenderer(CategoryCellRenderer())
        self._internal_table.getColumnModel().getColumn(3).setCellRenderer(StatusCellRenderer())
        self._results_tabs.addTab("Internal URLs (0)", internal_scroll)

        external_cols = ["#", "Method", "Category", "Status", "Length", "Host", "Params", "URL", "Source Page"]
        external_widths = [44, 68, 88, 68, 72, 160, 115, 360, 210]
        self._external_table, self._external_model, self._external_sorter, external_scroll = \
            self._make_url_table(external_cols, external_widths, url_col=7, source_col=8)
        self._external_table.getColumnModel().getColumn(1).setCellRenderer(MethodCellRenderer())
        self._external_table.getColumnModel().getColumn(2).setCellRenderer(CategoryCellRenderer())
        self._external_table.getColumnModel().getColumn(3).setCellRenderer(StatusCellRenderer())
        self._results_tabs.addTab("External URLs (0)", external_scroll)

        # Forms / Attack Surface tab
        forms_cols = ["#", "Method", "Action URL", "Fields / Payload", "Hidden / CSRF", "Source"]
        forms_widths = [48, 76, 360, 250, 175, 220]
        self._forms_table, self._forms_model, self._forms_sorter, forms_scroll = \
            self._make_url_table(forms_cols, forms_widths, url_col=2, source_col=5)
        self._forms_table.getColumnModel().getColumn(1).setCellRenderer(MethodCellRenderer())
        self._forms_table.getColumnModel().getColumn(4).setCellRenderer(CsrfCellRenderer())
        # Replace generic popup with form-aware popup (Send Form to Repeater!)
        for ml in list(self._forms_table.getMouseListeners()):
            if isinstance(ml, _TablePopupListener):
                self._forms_table.removeMouseListener(ml)
        self._forms_table.addMouseListener(_TablePopupListener(
            self._forms_table, lambda tbl: self._build_forms_popup(tbl)
        ))
        self._results_tabs.addTab("Forms / Attack Surface (0)", forms_scroll)

        # Site Tree tab with Expand/Collapse controls
        tree_wrap = JPanel(BorderLayout(0, 6))
        tree_wrap.setBackground(THEME["surface"])
        tree_wrap.setBorder(BorderFactory.createEmptyBorder(6, 0, 0, 0))

        tree_bar = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        tree_bar.setOpaque(False)
        exp_btn = ModernButton(
            "Expand All", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=24, font_size=11, radius=6, pad_x=10
        )
        exp_btn.addActionListener(lambda e: self._expand_all_tree())
        col_btn = ModernButton(
            "Collapse All", bg=THEME["surface_alt"], fg=THEME["text_sec"],
            outline=True, border_color=THEME["border_strong"],
            height=24, font_size=11, radius=6, pad_x=10
        )
        col_btn.addActionListener(lambda e: self._collapse_all_tree())
        tree_bar.add(exp_btn)
        tree_bar.add(col_btn)
        tree_wrap.add(tree_bar, BorderLayout.NORTH)

        self._root_node = DefaultMutableTreeNode("Site Map")
        self._tree_model = DefaultTreeModel(self._root_node)
        self._tree = JTree(self._tree_model)
        self._tree.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._tree.setRowHeight(24)
        self._tree.setBackground(THEME["surface"])
        self._tree.setCellRenderer(TreeCategoryRenderer())
        self._tree.setRootVisible(True)
        self._tree.setShowsRootHandles(True)
        tree_scroll = JScrollPane(self._tree)
        tree_scroll.setBorder(BorderFactory.createLineBorder(THEME["border"], 1))
        tree_scroll.getViewport().setBackground(THEME["surface"])
        tree_wrap.add(tree_scroll, BorderLayout.CENTER)
        self._results_tabs.addTab("Site Tree", tree_wrap)

        card.add(self._results_tabs, BorderLayout.CENTER)
        return card

    def _set_locked(self, locked):
        for c in self._locked:
            c.setEnabled(not locked)
        if locked:
            self._crawl_count_spinner.setEnabled(False)
            self._depth_spinner.setEnabled(False)
            self._spa_proxy_field.setEnabled(False)
        else:
            self._crawl_count_spinner.setEnabled(self._multi_radio.isSelected())
            self._depth_spinner.setEnabled(not self._no_limit_check.isSelected())
            self._spa_proxy_field.setEnabled(self._spa_check.isSelected())

    def _on_metric(self, kind):
        def _do():
            if kind == "excluded":
                self._excluded_count += 1
                self._chip_excluded.set_value(self._excluded_count)
            elif kind == "redirect":
                self._redirect_count += 1
                self._chip_redirects.set_value(self._redirect_count)
            elif kind == "soft404":
                self._soft404_count += 1
                self._chip_soft404.set_value(self._soft404_count)
        SwingUtilities.invokeLater(_do)

    def _on_throttle(self, wait_sec, reason):
        def _do():
            self._footer_status_lbl.setText(
                "Adaptive Backoff {:.1f}s ({})".format(wait_sec, reason)
            )
            self._footer_status_lbl.setForeground(Color(0xD97706))
        SwingUtilities.invokeLater(_do)

    def _on_form(self, form_entry):
        def _do():
            key = form_entry.dedup_key()
            if key in self._form_dedup_keys:
                return
            self._form_dedup_keys.add(key)
            self._form_records.append(form_entry)
            row_id = len(self._form_records)
            row = [
                row_id,
                form_entry.method,
                form_entry.action_url,
                form_entry.fields_summary(),
                form_entry.csrf_status_label(),
                form_entry.source_page or "seed"
            ]
            self._forms_model.addRow(row)
            self._chip_forms.set_value(row_id)
            self._results_tabs.setTitleAt(2, "Forms / Attack Surface ({})".format(row_id))
        SwingUtilities.invokeLater(_do)

    def _on_spa_request(self, ev):
        url = str(ev.get("url") or "")
        if not url:
            return
        method = str(ev.get("method") or "GET").upper()
        status = ev.get("status")
        ctype = str(ev.get("content_type") or "")
        is_int = bool(ev.get("is_internal", True))
        depth = int(ev.get("depth") or 0)
        source = str(ev.get("source") or "SPA (Playwright)")
        post_data = str(ev.get("post_data") or "")

        if method in ("POST", "PUT", "PATCH", "DELETE") and is_int:
            enctype = "application/json" if post_data.lstrip().startswith(("{", "[")) else "application/x-www-form-urlencoded"
            form_obj = FormEntry(
                entry_id=0,
                method=method,
                action_url=url,
                enctype=enctype,
                fields=[],
                source_page=source,
                raw_body=post_data
            )
            self._on_form(form_obj)

        if url in self._spa_seen_urls:
            return
        self._spa_seen_urls.add(url)

        entry_id = self._manager._next_id() if self._manager is not None else len(self._spa_seen_urls)
        entry = CrawlEntry(
            entry_id=entry_id,
            url=url,
            category=categorize_url(url),
            is_internal=is_int,
            depth=depth,
            status_code=status,
            content_type=ctype,
            source_page=source,
            method=method,
            response_length=len(post_data) if post_data else 0
        )
        self._on_entry(entry)

    def _on_spa_form(self, ev):
        action = str(ev.get("action") or "")
        if not action:
            return
        form_obj = FormEntry(
            entry_id=0,
            method=str(ev.get("method") or "GET").upper(),
            action_url=action,
            enctype=str(ev.get("enctype") or "application/x-www-form-urlencoded"),
            fields=ev.get("fields") or [],
            source_page=str(ev.get("source") or "SPA DOM"),
            hidden_fields=ev.get("hidden_fields"),
            csrf_fields=ev.get("csrf_fields")
        )
        self._on_form(form_obj)

    def _on_spa_status(self, level, msg):
        def _do():
            if level == "error":
                self._footer_status_lbl.setText("SPA Error: " + msg)
                self._footer_status_lbl.setForeground(THEME["red_dark"])
            elif level == "waf":
                self._footer_status_lbl.setText("SPA Alert: " + msg)
                self._footer_status_lbl.setForeground(Color(0xD97706))
            elif level in ("info", "done"):
                self._footer_status_lbl.setText("SPA: " + msg)
                self._footer_status_lbl.setForeground(THEME["blue"] if level == "info" else THEME["green_dark"])
        SwingUtilities.invokeLater(_do)

    def _on_entry(self, entry):
        def _do():
            status_display = entry.status_code
            if status_display is None:
                status_display = "ERR: " + entry.error_text if entry.error_text else "-"
            len_display = entry.response_length if entry.status_code is not None else "-"
            src_display = entry.source_page if entry.source_page else "seed"
            if entry.is_internal:
                row = [
                    entry.entry_id, entry.method, entry.category, status_display,
                    len_display, entry.depth, entry.params, entry.url, src_display
                ]
                self._internal_model.addRow(row)
                n = self._internal_model.getRowCount()
                self._chip_internal.set_value(n)
                self._results_tabs.setTitleAt(0, "Internal URLs ({})".format(n))
                self._add_to_tree(entry)
            else:
                row = [
                    entry.entry_id, entry.method, entry.category, status_display,
                    len_display, host_of(entry.url), entry.params, entry.url, src_display
                ]
                self._external_model.addRow(row)
                n = self._external_model.getRowCount()
                self._chip_external.set_value(n)
                self._results_tabs.setTitleAt(1, "External URLs ({})".format(n))
        SwingUtilities.invokeLater(_do)

    def _find_child_by_name(self, parent_node, name):
        for i in range(parent_node.getChildCount()):
            child = parent_node.getChildAt(i)
            data = child.getUserObject()
            if isinstance(data, SiteTreeNodeData) and data.name == name:
                return child
        return None

    def _insert_sorted(self, parent_node, child_node):
        key = child_node.getUserObject().sort_key()
        index = 0
        count = parent_node.getChildCount()
        while index < count:
            sibling = parent_node.getChildAt(index)
            if sibling.getUserObject().sort_key() > key:
                break
            index += 1
        self._tree_model.insertNodeInto(child_node, parent_node, index)
        return index

    def _add_to_tree(self, entry):
        try:
            path = path_of(entry.url)
        except Exception:
            path = entry.url
        parts = [p for p in path.split("/") if p]
        if not parts:
            parts = ["/"]

        current = self._root_node
        for part in parts[:-1]:
            found = self._find_child_by_name(current, part)
            if found is None:
                data = SiteTreeNodeData(part, is_folder=True)
                found = SiteTreeNode(data)
                self._insert_sorted(current, found)
            elif not found.getUserObject().is_folder:
                found.getUserObject().is_folder = True
                self._tree_model.removeNodeFromParent(found)
                self._insert_sorted(current, found)
            current = found

        leaf_name = parts[-1]
        existing = self._find_child_by_name(current, leaf_name)

        if existing is not None:
            data = existing.getUserObject()
            if data.is_folder:
                if data.category is None:
                    data.category = entry.category
                    data.full_url = entry.url
                    self._tree_model.nodeChanged(existing)
            return

        data = SiteTreeNodeData(leaf_name, is_folder=False)
        data.category = entry.category
        data.full_url = entry.url
        leaf_node = SiteTreeNode(data)
        self._insert_sorted(current, leaf_node)

    def _on_cookie_update(self, count):
        def _do():
            self._session_pill.set_state(
                "Auth Active ({} cookie{})".format(count, "s" if count != 1 else ""),
                THEME["green"],
                fg_color=Color(0xA7F3D0),
                border_color=Color(0x065F46)
            )
        SwingUtilities.invokeLater(_do)

    def _on_status(self, state):
        def _do():
            if state == "finished":
                self._running = False
                self._start_btn.setEnabled(True)
                self._stop_btn.setEnabled(False)
                self._set_locked(False)
                self._status_pill.set_state(
                    "Finished", THEME["amber"],
                    fg_color=Color(0xFDE68A), border_color=Color(0x92400E)
                )
                self._footer_status_lbl.setText("Crawl finished")
                self._footer_status_lbl.setForeground(Color(0xD97706))
                _log_info("Crawl finished.")
            elif state and state.startswith("session_expired"):
                reason = state.split(":", 1)[1].strip() if ":" in state else "auth failed"
                if self._spa_runner:
                    self._spa_runner.stop()
                    self._spa_runner = None
                self._running = False
                self._start_btn.setEnabled(True)
                self._stop_btn.setEnabled(False)
                self._set_locked(False)
                self._status_pill.set_state(
                    "Session Expired", THEME["red"],
                    fg_color=Color(0xFECACA), border_color=Color(0x991B1B)
                )
                self._session_pill.set_state(
                    "Session Expired", THEME["red"],
                    fg_color=Color(0xFECACA), border_color=Color(0x991B1B)
                )
                self._footer_status_lbl.setText("Halted -- Session Expired: " + reason)
                self._footer_status_lbl.setForeground(THEME["red_dark"])
                _log_error("Crawl halted -- Session Expired: " + reason)
        SwingUtilities.invokeLater(_do)

    def _exporter_forward(self, entry, method=None, req_headers=None, req_body=None,
                          resp_headers=None, resp_body=None, http_version=None,
                          elapsed=None):
        if not self._export_check.isSelected():
            return
        if not entry.is_internal:
            return
        if entry.status_code is None:
            return
        self._exporter_bridge.forward(
            entry, method, req_headers, req_body,
            resp_headers, resp_body, http_version, elapsed
        )

    def _start(self):
        if self._running:
            return
        seed_url = self._seed_field.getText().strip()
        if not seed_url:
            self._status_pill.set_state(
                "Seed URL Required", THEME["red"],
                fg_color=Color(0xFECACA), border_color=Color(0x991B1B)
            )
            self._footer_status_lbl.setText("Error: Seed URL is required")
            self._footer_status_lbl.setForeground(THEME["red_dark"])
            return
        if not re.match(r"^https?://", seed_url, re.IGNORECASE):
            seed_url = "http://" + seed_url

        worker_count = int(self._crawl_count_spinner.getValue()) if self._multi_radio.isSelected() else 1
        delay_seconds = float(self._delay_spinner.getValue())
        no_limit = self._no_limit_check.isSelected()
        max_depth = int(self._depth_spinner.getValue())
        robots_idx = self._robots_combo.getSelectedIndex()
        robots_mode = self._robots_modes[robots_idx][1] if 0 <= robots_idx < len(self._robots_modes) else ROBOTS_MODE_PENTEST
        custom_headers = parse_custom_headers(self._headers_area.getText())
        exclude_paths = self._exclude_field.getText()
        auto_api_seeds = self._api_seeds_check.isSelected()
        use_spa = self._spa_check.isSelected()
        spa_proxy = self._spa_proxy_field.getText().strip()

        self._manager = CrawlManager(
            fetcher=self._fetcher,
            seed_url=seed_url,
            worker_count=worker_count,
            delay_seconds=delay_seconds,
            max_depth=max_depth,
            no_limit=no_limit,
            robots_mode=robots_mode,
            on_entry=self._on_entry,
            on_status=self._on_status,
            exporter_callback=self._exporter_forward,
            custom_headers=custom_headers,
            exclude_paths=exclude_paths,
            max_redirect_hops=DEFAULT_MAX_REDIRECT_HOPS,
            on_cookie_update=self._on_cookie_update,
            on_metric=self._on_metric,
            auto_api_seeds=auto_api_seeds,
            on_form=self._on_form,
            max_per_pattern=DEFAULT_MAX_PER_PATTERN,
            enable_soft404=True,
            on_throttle=self._on_throttle
        )
        self._manager.start()

        if use_spa:
            self._spa_runner = SpaSidecarRunner(
                seed_url=seed_url,
                proxy_addr=spa_proxy or "127.0.0.1:8080",
                custom_headers=custom_headers,
                exclude_paths=exclude_paths,
                max_depth=max_depth,
                on_request=self._on_spa_request,
                on_form=self._on_spa_form,
                on_status=self._on_spa_status
            )
            self._spa_runner.start()
        else:
            self._spa_runner = None

        self._running = True
        self._start_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._set_locked(True)

        self._status_pill.set_state(
            "Crawling", THEME["green"],
            fg_color=Color(0xA7F3D0), border_color=Color(0x065F46)
        )
        self._footer_target_lbl.setText("Target: " + host_of(seed_url))
        self._footer_status_lbl.setText(
            "Running ({} worker{}, robots={})".format(
                worker_count, "s" if worker_count != 1 else "", robots_mode
            )
        )
        self._footer_status_lbl.setForeground(THEME["green_dark"])

        cookie_count = self._manager._cookie_jar.count()
        if self._manager._watchdog.enabled:
            self._session_pill.set_state(
                "Auth Active ({} cookie{})".format(cookie_count, "s" if cookie_count != 1 else ""),
                THEME["green"],
                fg_color=Color(0xA7F3D0),
                border_color=Color(0x065F46)
            )
        elif cookie_count:
            self._session_pill.set_state(
                "{} Cookie{}".format(cookie_count, "s" if cookie_count != 1 else ""),
                THEME["blue"],
                fg_color=Color(0xBFDBFE),
                border_color=Color(0x1E40AF)
            )
        else:
            self._session_pill.set_state(
                "Unauthenticated",
                THEME["text_muted"],
                fg_color=Color(0xCBD5E1),
                border_color=Color(0x334155)
            )

        _log_info("Started crawl. seed={} workers={} delay={} depth={} no_limit={} robots={} headers={} excludes={}".format(
            seed_url, worker_count, delay_seconds, max_depth, no_limit, robots_mode,
            len(custom_headers), len(self._manager._exclusion.patterns)))

    def _stop(self):
        if not self._running:
            return
        if self._manager:
            self._manager.stop()
        if self._spa_runner:
            self._spa_runner.stop()
            self._spa_runner = None
        self._running = False
        self._start_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._set_locked(False)
        self._status_pill.set_state(
            "Stopped", THEME["red"],
            fg_color=Color(0xFECACA), border_color=Color(0x991B1B)
        )
        self._footer_status_lbl.setText("Stopped by user")
        self._footer_status_lbl.setForeground(THEME["text_sec"])
        _log_info("Stopped.")

    def _clear(self):
        self._internal_model.setRowCount(0)
        self._external_model.setRowCount(0)
        self._forms_model.setRowCount(0)
        self._form_records = []
        self._form_dedup_keys = set()
        self._spa_seen_urls = set()
        self._excluded_count = 0
        self._redirect_count = 0
        self._soft404_count = 0
        self._chip_internal.set_value(0)
        self._chip_external.set_value(0)
        self._chip_forms.set_value(0)
        self._chip_soft404.set_value(0)
        self._chip_excluded.set_value(0)
        self._chip_redirects.set_value(0)
        self._results_tabs.setTitleAt(0, "Internal URLs (0)")
        self._results_tabs.setTitleAt(1, "External URLs (0)")
        self._results_tabs.setTitleAt(2, "Forms / Attack Surface (0)")
        self._root_node.removeAllChildren()
        self._tree_model.reload()
        self._footer_status_lbl.setText("Results cleared")
        self._footer_status_lbl.setForeground(THEME["text_muted"])