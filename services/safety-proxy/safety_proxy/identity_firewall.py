"""Identity Firewall (CRITICAL Anti-Brute-Force Guardrail).

Enforces:
1. Detects auth endpoints (/login, /signin, /auth, /oauth, /token, /reset, /forgot, /otp, /2fa, /verify, etc.)
   and GraphQL auth mutations.
2. Extracts target identities from JSON body (recursive), form-urlencoded, multipart form-data,
   query parameters, and HTTP Basic Authorization headers.
3. Hard-blocks (HTTP 403, X-OxHunter-Block-Reason: unauthorized-identity-bruteforce) any auth request
   targeting an identity NOT explicitly listed in `authorized_test_accounts`.
4. Enforces a strict sliding-window auth rate cap (default 8 req/min, configurable) even for
   authorized test accounts to prevent accidental account lockout.
"""
from __future__ import annotations

import base64
import json
import re
import time
from collections import deque
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from .models import EngagementPolicy, GuardrailDecision

# Auth path segment/compound patterns (avoids false positives on words like /author or /catalog)
AUTH_PATH_RE = re.compile(
    r"(?:^|/|_|-)(?:"
    r"auth|authenticate|authentication|"
    r"login|log-in|log_in|"
    r"signin|sign-in|sign_in|"
    r"oauth\d*|oidc|"
    r"token|tokens|"
    r"reset|reset-password|reset_password|resetpassword|password-reset|password_reset|"
    r"forgot|forgot-password|forgot_password|forgotpassword|recover|recovery|"
    r"otp|verify-otp|verify_otp|verifyotp|"
    r"2fa|mfa|totp|passcode|challenge|"
    r"verify|verification|verify-email|verify_email"
    r")(?:$|/|_|-|\.)",
    re.IGNORECASE,
)

# GraphQL operation names / mutations indicating authentication flows
GRAPHQL_AUTH_RE = re.compile(
    r"\b(?:login|signIn|signin|authenticate|requestOtp|verifyOtp|resetPassword|forgotPassword|verify2fa|mfaVerify|issueToken)\b",
    re.IGNORECASE,
)

# Normalized (lowercase, no _ or -) field names that represent an account identity
IDENTITY_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "email",
        "emailaddress",
        "mail",
        "username",
        "user",
        "userid",
        "login",
        "loginid",
        "account",
        "accountid",
        "accountname",
        "identifier",
        "identity",
        "phone",
        "phonenumber",
        "mobile",
        "mobilenumber",
        "handle",
        "principal",
        "uid",
        "sub",
        "subject",
    }
)

# Credential/OTP fields that indicate an active auth attempt even when identity is cookie-bound
CREDENTIAL_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "passcode",
        "otp",
        "totp",
        "code",
        "pin",
        "mfacode",
        "2facode",
        "verificationcode",
        "token",
        "secret",
    }
)

MULTIPART_FIELD_RE = re.compile(
    rb'name="([^"]+)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)\r?\n--',
    re.DOTALL,
)


def _normalize_key(key: str) -> str:
    return re.sub(r"[-_\s]", "", (key or "").strip().lower())


def _normalize_identity(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        s = str(value).strip().lower()
        return s or None
    if isinstance(value, str):
        s = value.strip().lower()
        return s or None
    return None


def _extract_from_mapping(
    obj: Any, identities: list[str], has_credentials: list[bool]
) -> None:
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            norm_key = _normalize_key(str(raw_key))
            if norm_key in CREDENTIAL_FIELD_NAMES and val not in (None, ""):
                has_credentials[0] = True
            if norm_key in IDENTITY_FIELD_NAMES:
                if isinstance(val, (dict, list)):
                    _extract_from_mapping(val, identities, has_credentials)
                else:
                    ident = _normalize_identity(val)
                    if ident is not None:
                        identities.append(ident)
            elif isinstance(val, (dict, list)):
                _extract_from_mapping(val, identities, has_credentials)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _extract_from_mapping(item, identities, has_credentials)


def is_auth_endpoint(
    url: str,
    body: bytes = b"",
    extra_patterns: list[str] | None = None,
) -> bool:
    parsed = urlparse(url if "://" in url else f"http://placeholder{url}")
    path = parsed.path or "/"
    if AUTH_PATH_RE.search(path):
        return True
    if extra_patterns:
        lower_path = path.lower()
        for pat in extra_patterns:
            p = (pat or "").strip().lower()
            if p and p in lower_path:
                return True
    # Also inspect GraphQL endpoints for auth mutations
    if "graphql" in path.lower() and body:
        try:
            text = body.decode("utf-8", errors="ignore")
            if GRAPHQL_AUTH_RE.search(text):
                return True
        except Exception:
            pass
    return False


def extract_identities_and_creds(
    url: str,
    headers: dict[str, str],
    body: bytes,
) -> tuple[list[str], bool]:
    """Return (deduplicated_normalized_identities, has_credential_fields)."""
    identities: list[str] = []
    has_creds = [False]

    # 1. Query string parameters
    parsed = urlparse(url if "://" in url else f"http://placeholder{url}")
    if parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=False)
        for k, vals in qs.items():
            norm_k = _normalize_key(k)
            if norm_k in CREDENTIAL_FIELD_NAMES:
                has_creds[0] = True
            if norm_k in IDENTITY_FIELD_NAMES:
                for v in vals:
                    ident = _normalize_identity(v)
                    if ident:
                        identities.append(ident)

    # 2. HTTP Basic Authorization header
    lower_headers = {k.lower(): v for k, v in headers.items()}
    auth_hdr = lower_headers.get("authorization", "")
    if auth_hdr.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_hdr.split(" ", 1)[1].strip()).decode(
                "utf-8", errors="ignore"
            )
            if ":" in decoded:
                user, passwd = decoded.split(":", 1)
                ident = _normalize_identity(user)
                if ident:
                    identities.append(ident)
                if passwd:
                    has_creds[0] = True
        except Exception:
            pass

    # 3. Request body (JSON, form-urlencoded, multipart)
    if body:
        content_type = lower_headers.get("content-type", "").lower()
        parsed_body = False

        if "json" in content_type or body.lstrip().startswith((b"{", b"[")):
            try:
                data = json.loads(body.decode("utf-8", errors="replace"))
                _extract_from_mapping(data, identities, has_creds)
                parsed_body = True
            except (ValueError, TypeError):
                pass

        if not parsed_body and "multipart/form-data" in content_type:
            for match in MULTIPART_FIELD_RE.finditer(body):
                field_name = match.group(1).decode("utf-8", errors="ignore")
                field_val = match.group(2).decode("utf-8", errors="ignore").strip()
                norm_k = _normalize_key(field_name)
                if norm_k in CREDENTIAL_FIELD_NAMES and field_val:
                    has_creds[0] = True
                if norm_k in IDENTITY_FIELD_NAMES:
                    ident = _normalize_identity(field_val)
                    if ident:
                        identities.append(ident)
            parsed_body = True

        if not parsed_body and (
            "application/x-www-form-urlencoded" in content_type or b"=" in body
        ):
            try:
                text = body.decode("utf-8", errors="ignore")
                qs_body = parse_qs(text, keep_blank_values=False)
                for k, vals in qs_body.items():
                    norm_k = _normalize_key(k)
                    if norm_k in CREDENTIAL_FIELD_NAMES:
                        has_creds[0] = True
                    if norm_k in IDENTITY_FIELD_NAMES:
                        for v in vals:
                            ident = _normalize_identity(v)
                            if ident:
                                identities.append(ident)
            except Exception:
                pass

    # Deduplicate preserving order
    deduped: list[str] = []
    seen: set[str] = set()
    for ident in identities:
        if ident not in seen:
            seen.add(ident)
            deduped.append(ident)
    return deduped, has_creds[0]


class IdentityFirewall:
    """Enforces authorized_test_accounts allowlist & sliding-window auth rate cap."""

    WINDOW_SECONDS = 60.0

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        # Keyed by (engagement_id, bucket_key) -> deque of request timestamps
        self._auth_windows: dict[tuple[str, str], deque[float]] = {}

    def clear_engagement(self, engagement_id: str) -> None:
        keys = [k for k in self._auth_windows if k[0] == engagement_id]
        for k in keys:
            del self._auth_windows[k]

    def evaluate(
        self,
        engagement_id: str,
        policy: EngagementPolicy,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes = b"",
    ) -> GuardrailDecision:
        if not policy.identity_firewall_enabled:
            return GuardrailDecision(
                allowed=True,
                reason="identity-firewall-disabled",
                status_code=200,
            )

        if not is_auth_endpoint(url, body, policy.extra_auth_path_patterns):
            return GuardrailDecision(
                allowed=True,
                reason="non-auth-endpoint",
                status_code=200,
            )

        identities, has_creds = extract_identities_and_creds(url, headers, body)
        meth = (method or "GET").upper()

        # Benign GET/HEAD/OPTIONS to fetch a login page with no identity or credentials
        if meth in {"GET", "HEAD", "OPTIONS"} and not identities and not has_creds:
            return GuardrailDecision(
                allowed=True,
                reason="auth-page-read",
                status_code=200,
            )

        authorized_set = {
            acc.strip().lower()
            for acc in policy.authorized_test_accounts
            if acc and acc.strip()
        }

        # 1. Hard-block any identity not in authorized_test_accounts
        if identities:
            unauthorized = [ident for ident in identities if ident not in authorized_set]
            if unauthorized:
                return GuardrailDecision(
                    allowed=False,
                    reason="unauthorized-identity-bruteforce",
                    status_code=403,
                    detail=(
                        f"Identity '{unauthorized[0]}' is NOT in authorized_test_accounts. "
                        "Credential stuffing / brute-force against non-authorized accounts is prohibited."
                    ),
                    detected_identities=identities,
                )

        # 2. Enforce strict sliding-window auth rate cap (default 8 req/min)
        now = self._clock()
        parsed = urlparse(url if "://" in url else f"http://placeholder{url}")
        host = (parsed.hostname or "unknown").lower()

        bucket_keys = (
            [f"id:{ident}" for ident in identities]
            if identities
            else [f"host:{host}"]
        )

        limit = policy.auth_rate_limit_per_min
        cutoff = now - self.WINDOW_SECONDS

        # Check all relevant buckets first before recording
        for bkey in bucket_keys:
            window = self._auth_windows.setdefault((engagement_id, bkey), deque())
            while window and window[0] <= cutoff:
                window.popleft()
            if len(window) >= limit:
                retry_after = max(1.0, (window[0] + self.WINDOW_SECONDS) - now)
                return GuardrailDecision(
                    allowed=False,
                    reason="auth-rate-limit-exceeded",
                    status_code=429,
                    detail=(
                        f"Auth rate limit exceeded ({limit} req/min) for {bkey} "
                        "to prevent accidental account lockout."
                    ),
                    retry_after=round(retry_after, 2),
                    detected_identities=identities,
                )

        # Record timestamp in all buckets
        for bkey in bucket_keys:
            self._auth_windows[(engagement_id, bkey)].append(now)

        return GuardrailDecision(
            allowed=True,
            reason="authorized-identity",
            status_code=200,
            detail="Auth request targets authorized test account within rate cap.",
            detected_identities=identities,
        )
