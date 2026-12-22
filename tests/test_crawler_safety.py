"""Bounded crawler safety tests: oversized responses, timeouts, and out-of-scope redirect blocking."""

from __future__ import annotations

import httpx
import pytest

from fixtures.dojo_app import create_dojo_app
from sentinel.discovery.crawler import BoundedCrawler
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.models import ScopeConfig


def _lab_scope(target_url: str, **overrides) -> ScopeConfig:
    base = dict(
        target_url=target_url,
        allowed_domains=["127.0.0.1"],
        excluded_paths=["/logout"],
        allow_localhost=True,
        max_pages=10,
        max_depth=1,
        max_requests=25,
        rate_limit_rps=100.0,
        timeout_seconds=1.0,
        max_response_bytes=32768,
        check_well_known=False,
        check_dns_posture=False,
        written_authorization_confirmed=True,
    )
    base.update(overrides)
    return ScopeConfig(**base)


@pytest.mark.asyncio
async def test_oversized_response_truncated_safely_without_crashing():
    dojo = create_dojo_app("vulnerable")
    scope = _lab_scope("http://127.0.0.1:8099/oversized", max_pages=1, max_response_bytes=32768)
    guard = ScopeGuard(scope)
    crawler = BoundedCrawler(guard, transport=httpx.ASGITransport(app=dojo))
    res = await crawler.run()

    assert len(res.assets) == 1
    assert res.assets[0].truncated is True
    assert res.assets[0].response_bytes == 32768
    assert res.assets[0].error is None


@pytest.mark.asyncio
async def test_timeout_handled_gracefully_without_crashing():
    dojo = create_dojo_app("vulnerable")
    scope = _lab_scope("http://127.0.0.1:8099/slow?delay=2.5", max_pages=1, timeout_seconds=0.6)
    guard = ScopeGuard(scope)
    crawler = BoundedCrawler(guard, transport=httpx.ASGITransport(app=dojo))
    res = await crawler.run()

    assert len(res.assets) == 1
    assert res.assets[0].error is not None
    assert "timed out" in res.assets[0].error.lower()


@pytest.mark.asyncio
async def test_out_of_scope_redirect_blocked_during_crawl():
    dojo = create_dojo_app("vulnerable")
    scope = _lab_scope("http://127.0.0.1:8099/redirect-out", max_pages=1)
    guard = ScopeGuard(scope)
    crawler = BoundedCrawler(guard, transport=httpx.ASGITransport(app=dojo))
    res = await crawler.run()

    assert len(res.redirect_graph) == 1
    assert res.redirect_graph[0].blocked is True
    assert "out-of-scope-attacker.example" in res.redirect_graph[0].target_url
    assert any(b["context"] == "redirect" for b in guard.blocked_records)
