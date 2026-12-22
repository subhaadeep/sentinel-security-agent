"""ScopeGuard security boundary tests (Target: 100% enforcement)."""

from __future__ import annotations

import pytest

from sentinel.discovery.scope_guard import ScopeGuard, normalize_url
from sentinel.models import ScopeConfig


def _scope(**overrides) -> ScopeConfig:
    base = dict(
        target_url="https://nyutron.example/",
        allowed_domains=["nyutron.example"],
        excluded_paths=["/logout", "/admin", "/delete"],
        allow_subdomains=False,
        allow_localhost=False,
        max_requests=5,
        rate_limit_rps=100.0,
        written_authorization_confirmed=True,
    )
    base.update(overrides)
    return ScopeConfig(**base)


def test_authorization_gate_blocks_unconfirmed_scan():
    guard = ScopeGuard(_scope(written_authorization_confirmed=False))
    with pytest.raises(PermissionError, match="Authorization required"):
        guard.require_authorization()


def test_domain_allowlist_and_subdomain_policy():
    guard = ScopeGuard(_scope(allow_subdomains=False))
    assert guard.check_url("https://nyutron.example/about").allowed is True
    assert guard.check_url("https://sub.nyutron.example/about").allowed is False
    assert guard.check_url("https://evil.example/").allowed is False

    sub_guard = ScopeGuard(_scope(allow_subdomains=True))
    assert sub_guard.check_url("https://docs.nyutron.example/guide").allowed is True
    assert sub_guard.check_url("https://notnyutron.example/").allowed is False


def test_excluded_paths_and_schemes_blocked():
    guard = ScopeGuard(_scope())
    assert guard.check_url("https://nyutron.example/logout").allowed is False
    assert guard.check_url("https://nyutron.example/admin/users").allowed is False
    assert guard.check_url("https://nyutron.example/delete/item").allowed is False
    assert guard.check_url("javascript:alert(1)").allowed is False
    assert guard.check_url("file:///etc/passwd").allowed is False
    assert guard.check_url("ftp://nyutron.example/file").allowed is False


def test_ssrf_private_and_metadata_ips_blocked():
    # Even when allow_localhost=True, cloud metadata and RFC1918 private IPs MUST stay blocked!
    lab_guard = ScopeGuard(
        _scope(
            target_url="http://127.0.0.1:8099/",
            allowed_domains=["127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1"],
            allow_localhost=True,
        )
    )
    assert lab_guard.check_url("http://127.0.0.1:8099/").allowed is True
    assert lab_guard.check_url("http://169.254.169.254/latest/meta-data/").allowed is False
    assert lab_guard.check_url("http://10.0.0.1/internal").allowed is False
    assert lab_guard.check_url("http://192.168.1.1/router").allowed is False

    prod_guard = ScopeGuard(_scope(allowed_domains=["127.0.0.1", "localhost"], allow_localhost=False))
    assert prod_guard.check_url("http://127.0.0.1:8099/").allowed is False
    assert prod_guard.check_url("http://localhost:8099/").allowed is False


def test_redirect_to_out_of_scope_host_is_blocked():
    guard = ScopeGuard(_scope())
    dec = guard.check_redirect("https://nyutron.example/login", "https://attacker.invalid/steal")
    assert dec.allowed is False
    assert any(ev.event_type == "redirect_blocked" for ev in guard.audit_events)


@pytest.mark.asyncio
async def test_request_budget_enforced():
    guard = ScopeGuard(_scope(max_requests=2))
    assert await guard.acquire_request_slot("https://nyutron.example/1") is True
    assert await guard.acquire_request_slot("https://nyutron.example/2") is True
    assert await guard.acquire_request_slot("https://nyutron.example/3") is False


def test_url_normalization():
    assert normalize_url("HTTPS://Nyutron.Example:443//docs#section") == "https://nyutron.example/docs"
    assert normalize_url("http://example.com:80/") == "http://example.com/"
