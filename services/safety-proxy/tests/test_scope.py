"""Unit tests for the Strict Scope Engine (aligned with guardian_scope.py)."""
from __future__ import annotations

import ipaddress

import pytest

from safety_proxy.models import EngagementPolicy
from safety_proxy.scope import ScopeEngine


def _make_policy(**overrides) -> EngagementPolicy:
    base = {
        "in_scope_domains": ["example.com", "*.staging.acme.io"],
        "out_of_scope_domains": ["payments.example.com", "*.corp.staging.acme.io"],
        "in_scope_cidrs": ["203.0.113.0/24"],
        "out_of_scope_paths": ["/logout", "/admin/nuke", "/billing/*/cancel"],
        "allow_local_lab": False,
    }
    base.update(overrides)
    return EngagementPolicy(**base)


def test_in_scope_domains_and_wildcards():
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy()

    assert engine.evaluate_sync(policy, "https://example.com/api/v1/items").allowed
    assert engine.evaluate_sync(policy, "https://api.example.com/v2/profile").allowed
    assert engine.evaluate_sync(policy, "https://app.staging.acme.io/dashboard").allowed


def test_out_of_scope_domains_and_precedence():
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy()

    # Completely unrelated domain
    dec = engine.evaluate_sync(policy, "https://evil.org/steal")
    assert not dec.allowed
    assert dec.reason == "out-of-scope"
    assert dec.status_code == 403

    # Subdomain explicitly in out_of_scope_domains overrides in_scope parent
    dec2 = engine.evaluate_sync(policy, "https://payments.example.com/charge")
    assert not dec2.allowed
    assert dec2.reason == "scope-out"

    # Wildcard out_of_scope_domains overrides wildcard in_scope_domains
    dec3 = engine.evaluate_sync(policy, "https://hr.corp.staging.acme.io/")
    assert not dec3.allowed
    assert dec3.reason == "scope-out"


def test_in_scope_cidrs():
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy()

    assert engine.evaluate_sync(policy, "http://203.0.113.42/health").allowed
    dec = engine.evaluate_sync(policy, "http://198.51.100.10/health")
    assert not dec.allowed
    assert dec.reason == "out-of-scope"


def test_out_of_scope_paths():
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy()

    dec1 = engine.evaluate_sync(policy, "https://example.com/logout")
    assert not dec1.allowed
    assert dec1.reason == "scope-out-path"

    dec2 = engine.evaluate_sync(policy, "https://example.com/admin/nuke/all")
    assert not dec2.allowed
    assert dec2.reason == "scope-out-path"

    dec3 = engine.evaluate_sync(policy, "https://example.com/billing/sub_123/cancel")
    assert not dec3.allowed
    assert dec3.reason == "scope-out-path"

    # Traversal attempt to reach /logout
    dec4 = engine.evaluate_sync(policy, "https://example.com/api/../logout")
    assert not dec4.allowed
    assert dec4.reason == "scope-out-path"


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/admin",
        "http://127.1/admin",
        "http://2130706433/admin",  # Decimal 127.0.0.1
        "http://0x7f000001/admin",  # Hex 127.0.0.1
        "http://10.0.0.5/internal",
        "http://172.16.10.2/internal",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/secret",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://localhost:3000/api",
        "http://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_internal_private_and_metadata_ips_blocked_by_default(blocked_url: str):
    engine = ScopeEngine(dns_check_enabled=False)
    # Even if attacker/misconfig adds 127.0.0.1 to in_scope_domains, allow_local_lab=False still blocks!
    policy = _make_policy(
        in_scope_domains=["example.com", "127.0.0.1", "localhost"],
        in_scope_cidrs=["10.0.0.0/8", "192.168.0.0/16"],
        allow_local_lab=False,
    )
    dec = engine.evaluate_sync(policy, blocked_url)
    assert not dec.allowed
    assert dec.reason == "internal-ip-blocked"
    assert dec.status_code == 403


def test_dns_rebinding_to_internal_or_metadata_ip_blocked():
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy(allow_local_lab=False)

    dec_meta = engine.evaluate_sync(
        policy,
        "https://rebind.example.com/latest/meta-data/",
        resolved_ips=[ipaddress.ip_address("169.254.169.254")],
    )
    assert not dec_meta.allowed
    assert dec_meta.reason == "internal-ip-blocked"

    dec_loopback = engine.evaluate_sync(
        policy,
        "https://rebind.example.com/admin",
        resolved_ips=[ipaddress.ip_address("127.0.0.1")],
    )
    assert not dec_loopback.allowed
    assert dec_loopback.reason == "internal-ip-blocked"


def test_allow_local_lab_permits_loopback_but_still_blocks_metadata():
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy(
        in_scope_domains=["127.0.0.1", "localhost"],
        in_scope_cidrs=["127.0.0.0/8"],
        allow_local_lab=True,
    )
    assert engine.evaluate_sync(policy, "http://127.0.0.1:3001/rest/products").allowed
    assert engine.evaluate_sync(policy, "http://localhost:8880/identity/api/v2/user").allowed

    # Cloud metadata MUST remain blocked even when allow_local_lab=True
    dec = engine.evaluate_sync(policy, "http://169.254.169.254/latest/meta-data/")
    assert not dec.allowed
    assert dec.reason == "internal-ip-blocked"


@pytest.mark.parametrize(
    "url,expected_allowed",
    [
        ("https://example.com/", False),
        ("https://example.com/users", False),
        ("https://example.com/users/", False),
        ("https://example.com//users", False),
        ("https://example.com/api/../users", False),
        ("https://example.com/users/42", True),
        ("https://example.com/api/v1/users/42", True),
    ],
)
def test_destructive_collection_delete_blocked(url: str, expected_allowed: bool):
    engine = ScopeEngine(dns_check_enabled=False)
    policy = _make_policy()
    dec = engine.evaluate_sync(policy, url, method="DELETE")
    assert dec.allowed is expected_allowed
    if not expected_allowed:
        assert dec.reason == "destructive-collection-delete"
        assert dec.status_code == 403
