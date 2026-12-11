"""Unit tests for the Identity Firewall (Anti-Brute-Force & Auth Rate Cap)."""
from __future__ import annotations

import base64
import json

import pytest

from safety_proxy.identity_firewall import IdentityFirewall, is_auth_endpoint
from safety_proxy.models import EngagementPolicy


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _policy(**overrides) -> EngagementPolicy:
    base = {
        "in_scope_domains": ["target.example.com"],
        "authorized_test_accounts": [
            "alice@test.local",
            "bob@test.local",
            "test_user_42",
            "+15550109999",
        ],
        "auth_rate_limit_per_min": 5,
    }
    base.update(overrides)
    return EngagementPolicy(**base)


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://target.example.com/login", True),
        ("https://target.example.com/api/v1/auth/signin", True),
        ("https://target.example.com/oauth2/token", True),
        ("https://target.example.com/account/forgot-password", True),
        ("https://target.example.com/api/reset", True),
        ("https://target.example.com/api/2fa/verify", True),
        ("https://target.example.com/api/otp/check", True),
        ("https://target.example.com/api/author/123", False),
        ("https://target.example.com/api/products/list", False),
    ],
)
def test_auth_endpoint_detection(url: str, expected: bool):
    assert is_auth_endpoint(url) is expected


def test_unauthorized_json_identity_hard_blocked_403():
    fw = IdentityFirewall()
    pol = _policy()

    body = json.dumps({"email": "victim@corp.com", "password": "Password123!"}).encode()
    dec = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/api/v1/login",
        {"Content-Type": "application/json"},
        body,
    )
    assert not dec.allowed
    assert dec.status_code == 403
    assert dec.reason == "unauthorized-identity-bruteforce"
    assert "victim@corp.com" in dec.detected_identities


def test_unauthorized_nested_json_and_graphql_blocked():
    fw = IdentityFirewall()
    pol = _policy()

    nested_body = json.dumps(
        {"payload": {"user": {"username": "ceo_admin"}}, "otp": "123456"}
    ).encode()
    dec = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/api/2fa/verify",
        {"Content-Type": "application/json"},
        nested_body,
    )
    assert not dec.allowed
    assert dec.status_code == 403
    assert dec.reason == "unauthorized-identity-bruteforce"

    gql_body = json.dumps(
        {
            "query": "mutation Login($input: LoginInput!) { signIn(input: $input) { token } }",
            "variables": {"input": {"email": "stranger@corp.com", "password": "guess"}},
        }
    ).encode()
    dec_gql = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/graphql",
        {"Content-Type": "application/json"},
        gql_body,
    )
    assert not dec_gql.allowed
    assert dec_gql.status_code == 403
    assert dec_gql.reason == "unauthorized-identity-bruteforce"


def test_unauthorized_form_query_multipart_and_basic_auth_blocked():
    fw = IdentityFirewall()
    pol = _policy()

    # Form-urlencoded
    dec_form = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/signin",
        {"Content-Type": "application/x-www-form-urlencoded"},
        b"username=admin&password=wrong",
    )
    assert not dec_form.allowed
    assert dec_form.reason == "unauthorized-identity-bruteforce"

    # Query string
    dec_qs = fw.evaluate(
        "eng-1",
        pol,
        "GET",
        "https://target.example.com/api/otp/verify?phone=+15559990000&code=000000",
        {},
        b"",
    )
    assert not dec_qs.allowed
    assert dec_qs.reason == "unauthorized-identity-bruteforce"

    # Multipart form-data
    mp = (
        b"--boundary123\r\n"
        b'Content-Disposition: form-data; name="email"\r\n\r\n'
        b"victim2@corp.com\r\n"
        b"--boundary123--\r\n"
    )
    dec_mp = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/forgot",
        {"Content-Type": "multipart/form-data; boundary=boundary123"},
        mp,
    )
    assert not dec_mp.allowed
    assert dec_mp.reason == "unauthorized-identity-bruteforce"

    # Basic Auth header
    token = base64.b64encode(b"root:toor").decode()
    dec_basic = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/oauth/token",
        {"Authorization": f"Basic {token}"},
        b"",
    )
    assert not dec_basic.allowed
    assert dec_basic.reason == "unauthorized-identity-bruteforce"


def test_authorized_account_allowed_and_sliding_window_rate_cap_enforced():
    clock = FakeClock()
    fw = IdentityFirewall(clock=clock)
    pol = _policy(auth_rate_limit_per_min=5)

    body = json.dumps({"email": "ALICE@Test.Local", "password": "TestPassword!"}).encode()

    # First 5 attempts within 60 seconds succeed
    for i in range(5):
        clock.advance(2.0)
        dec = fw.evaluate(
            "eng-1",
            pol,
            "POST",
            "https://target.example.com/api/auth/login",
            {"Content-Type": "application/json"},
            body,
        )
        assert dec.allowed, f"Attempt {i + 1} should be allowed"

    # 6th attempt within the 60s sliding window MUST be blocked with 429
    dec_blocked = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/api/auth/login",
        {"Content-Type": "application/json"},
        body,
    )
    assert not dec_blocked.allowed
    assert dec_blocked.status_code == 429
    assert dec_blocked.reason == "auth-rate-limit-exceeded"
    assert dec_blocked.retry_after is not None and dec_blocked.retry_after > 0

    # Meanwhile Bob (another authorized account) has an independent bucket and is allowed
    bob_body = json.dumps({"email": "bob@test.local", "password": "BobPassword!"}).encode()
    dec_bob = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/api/auth/login",
        {"Content-Type": "application/json"},
        bob_body,
    )
    assert dec_bob.allowed

    # After sliding window expires (advance 60s), Alice is allowed again
    clock.advance(60.0)
    dec_recovered = fw.evaluate(
        "eng-1",
        pol,
        "POST",
        "https://target.example.com/api/auth/login",
        {"Content-Type": "application/json"},
        body,
    )
    assert dec_recovered.allowed


def test_benign_get_login_page_allowed():
    fw = IdentityFirewall()
    pol = _policy()
    dec = fw.evaluate("eng-1", pol, "GET", "https://target.example.com/login", {}, b"")
    assert dec.allowed
    assert dec.reason == "auth-page-read"
