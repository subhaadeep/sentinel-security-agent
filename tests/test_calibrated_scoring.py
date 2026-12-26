"""Tests for the 5-pillar calibrated scoring rubric and check calibrations."""

from __future__ import annotations

import httpx
import pytest

from fixtures.dojo_app import create_dojo_app
from sentinel.checks import (
    compute_scan_summary,
    normalize_and_deduplicate,
    run_content_dom_checks,
    run_cookie_checks,
    run_header_checks,
    run_redirect_and_cors_checks,
    run_tls_https_checks,
)
from sentinel.checks.normalizer import score_to_grade
from sentinel.evaluation import _make_lab_scope
from sentinel.models import (
    AssetRecord,
    RedirectHop,
    ScanRun,
    ScopeConfig,
    Severity,
    TLSInfo,
)
from sentinel.pipeline import SentinelPipeline
from sentinel.reporting import export_html_report, export_markdown_report
from sentinel.triage import TriageEngine


def test_grade_boundaries():
    assert score_to_grade(95.0) == "A+"
    assert score_to_grade(94.9) == "A"
    assert score_to_grade(88.0) == "A"
    assert score_to_grade(87.9) == "B+"
    assert score_to_grade(82.0) == "B+"
    assert score_to_grade(81.9) == "B"
    assert score_to_grade(74.0) == "B"
    assert score_to_grade(73.9) == "C"
    assert score_to_grade(60.0) == "C"
    assert score_to_grade(59.9) == "D"
    assert score_to_grade(45.0) == "D"
    assert score_to_grade(44.9) == "F"


def test_cookie_classification_separates_non_auth_from_session_cookies():
    asset = AssetRecord(
        url="https://www.amazon.in/",
        final_url="https://www.amazon.in/",
        status_code=200,
        page_type="html",
        set_cookies=[
            "session-id=123-456; Path=/; Secure; SameSite=Lax",
            "session-id-time=2082787201l; Path=/; Secure",
            "i18n-prefs=INR; Path=/",
            "lc-acbin=en_IN; Path=/",
            "ubid-acbin=987-654; Path=/",
            "lang=en; Path=/",
            "theme=dark; Path=/",
            "currency=INR; Path=/",
            "consent=accepted; Path=/",
            "auth_prefs=compact; Path=/",
        ],
    )
    findings = run_cookie_checks([asset])

    # Only true session-id missing HttpOnly should be Medium.
    medium_findings = [f for f in findings if f.severity == Severity.MEDIUM]
    assert len(medium_findings) == 1
    assert medium_findings[0].check_id == "COOKIE-001"
    assert medium_findings[0].evidence["cookie_name"] == "session-id"
    assert medium_findings[0].evidence["cookie_class"] == "session_auth"

    # Non-auth cookies must never trigger Medium.
    for name in (
        "session-id-time",
        "i18n-prefs",
        "lc-acbin",
        "ubid-acbin",
        "lang",
        "theme",
        "currency",
        "consent",
        "auth_prefs",
    ):
        cookie_findings = [f for f in findings if f.evidence.get("cookie_name") == name]
        assert cookie_findings
        assert all(f.severity in (Severity.INFO, Severity.LOW) for f in cookie_findings), (
            f"Non-auth cookie {name} should not be Medium+: {[f.severity for f in cookie_findings]}"
        )
        assert all(f.evidence.get("cookie_class") == "non_auth" for f in cookie_findings)


def test_sibling_brand_cdn_sri_rated_info_while_third_party_stays_low():
    amazon_page = AssetRecord(
        url="https://www.amazon.in/dp/B001",
        final_url="https://www.amazon.in/dp/B001",
        status_code=200,
        page_type="html",
        body_excerpt='<html><head><script src="https://m.media-amazon.com/images/I/app.js"></script></head></html>',
    )
    shopify_page = AssetRecord(
        url="https://mycoolshop.myshopify.com/",
        final_url="https://mycoolshop.myshopify.com/",
        status_code=200,
        page_type="html",
        body_excerpt='<html><head><script src="https://cdn.shopify.com/s/files/theme.js"></script></head></html>',
    )
    third_party_page = AssetRecord(
        url="http://127.0.0.1:8099/legacy",
        final_url="http://127.0.0.1:8099/legacy",
        status_code=200,
        page_type="html",
        body_excerpt='<html><head><script src="https://cdn.example-thirdparty.test/lib/chart.min.js"></script></head></html>',
    )

    f_amazon = run_content_dom_checks([amazon_page])
    assert len(f_amazon) == 1
    assert f_amazon[0].check_id == "DOM-002"
    assert f_amazon[0].severity == Severity.INFO
    assert f_amazon[0].evidence["sibling_cdn_only"] is True

    f_shopify = run_content_dom_checks([shopify_page])
    assert len(f_shopify) == 1
    assert f_shopify[0].check_id == "DOM-002"
    assert f_shopify[0].severity == Severity.INFO
    assert f_shopify[0].evidence["sibling_cdn_only"] is True

    f_third = run_content_dom_checks([third_party_page])
    assert len(f_third) == 1
    assert f_third[0].check_id == "DOM-002"
    assert f_third[0].severity == Severity.LOW
    assert f_third[0].evidence["sibling_cdn_only"] is False


def test_minor_csp_gaps_tagged_as_info_hardening_and_scored_gently():
    asset = AssetRecord(
        url="https://secure.example/",
        final_url="https://secure.example/",
        status_code=200,
        page_type="html",
        headers={
            "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
        },
    )
    findings = run_header_checks([asset])
    assert len(findings) == 1
    assert findings[0].check_id == "WEB-HEADER-002"
    assert findings[0].severity == Severity.INFO
    assert findings[0].evidence["minor_hardening_only"] is True

    summary = compute_scan_summary(
        findings,
        [asset],
        requests_sent=1,
        blocked_out_of_scope=0,
        prompt_injections=[],
    )
    # Minor CSP gap alone costs 2 pts (98.0/100, Grade A+).
    assert summary.security_score == 98.0
    assert summary.grade == "A+"


def test_amazon_like_20_page_site_scores_grade_b_or_higher():
    tls_info = TLSInfo(
        host="www.amazon.in",
        port=443,
        https_enabled=True,
        protocol_version="TLSv1.3",
        cipher_name="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        verified=True,
        days_until_expiry=185,
        http_redirects_to_https=True,
        http_redirect_target="https://www.amazon.in/",
    )
    dns_posture = {
        "domain": "amazon.in",
        "checked": True,
        "spf": ["v=spf1 include:spf.amazon.com -all"],
        "dmarc": ["v=DMARC1; p=quarantine; rua=mailto:dmarc@amazon.in"],
        "caa": [],
    }
    redirect_graph = [
        RedirectHop(
            source_url="http://www.amazon.in/",
            target_url="https://www.amazon.in/",
            status_code=301,
            protocol_downgrade=False,
        )
    ]

    assets: list[AssetRecord] = []
    for i in range(20):
        headers = {
            "strict-transport-security": "max-age=47474747; includeSubDomains; preload",
            "x-frame-options": "SAMEORIGIN",
            "x-content-type-options": "nosniff",
        }
        # 16 of 20 pages have CSP (with unsafe-inline); 4 pages lack CSP.
        if i < 16:
            headers["content-security-policy"] = (
                "default-src 'self' https:; script-src 'self' 'unsafe-inline' https://m.media-amazon.com; "
                "frame-ancestors 'self'"
            )
        # 17 of 20 pages miss Referrer-Policy.
        if i >= 17:
            headers["referrer-policy"] = "strict-origin-when-cross-origin"
            headers["permissions-policy"] = "geolocation=()"

        set_cookies = []
        if i == 0:
            set_cookies = [
                "session-id=259-0000000-0000000; Path=/; Secure; SameSite=Lax",
                "session-id-time=2082787201l; Path=/; Secure",
                "i18n-prefs=INR; Path=/",
                "lc-acbin=en_IN; Path=/",
                "ubid-acbin=259-1111111-1111111; Path=/",
            ]

        assets.append(
            AssetRecord(
                url=f"https://www.amazon.in/page-{i}",
                final_url=f"https://www.amazon.in/page-{i}",
                status_code=200,
                content_type="text/html; charset=utf-8",
                page_type="html",
                headers=headers,
                set_cookies=set_cookies,
                body_excerpt=(
                    "<html><head>"
                    '<script src="https://m.media-amazon.com/images/I/ui.js"></script>'
                    '<link rel="stylesheet" href="https://m.media-amazon.com/images/I/site.css" />'
                    "</head><body><h1>Catalog</h1></body></html>"
                ),
            )
        )

    raw_findings = []
    raw_findings.extend(run_tls_https_checks("https://www.amazon.in/", tls_info))
    raw_findings.extend(run_header_checks(assets))
    raw_findings.extend(run_cookie_checks(assets))
    raw_findings.extend(run_redirect_and_cors_checks(assets, redirect_graph))
    raw_findings.extend(run_content_dom_checks(assets, origin_url="https://www.amazon.in/"))

    findings = normalize_and_deduplicate(raw_findings, exposure="public")
    summary = compute_scan_summary(
        findings,
        assets,
        requests_sent=20,
        blocked_out_of_scope=0,
        prompt_injections=[],
        tls_info=tls_info,
        dns_posture=dns_posture,
        redirect_graph=redirect_graph,
    )
    triage = TriageEngine()
    summary.executive_summary = triage.synthesize_executive_summary(
        "https://www.amazon.in/", findings, summary
    )

    assert summary.security_score >= 74.0, f"Expected >= 74 (Grade B+), got {summary.security_score} ({summary.grade})"
    assert summary.grade in ("A+", "A", "B+", "B")
    assert len(summary.pillar_scores) == 5
    assert sum(p.max_score for p in summary.pillar_scores) == 100.0
    assert summary.unique_issue_types < summary.total_findings
    passed_ids = {c.control_id for c in summary.passed_controls}
    assert {
        "TLS-1.2+",
        "TLS-CERT",
        "TLS-REDIRECT",
        "HDR-HSTS",
        "HDR-CLICKJACK",
        "HDR-NOSNIFF",
        "CORS-SAFE",
        "DOM-NO-MIXED",
        "INFO-NO-LEAKS",
        "DNS-SPF",
        "DNS-DMARC",
        "AI-PROMPTGUARD",
    }.issubset(passed_ids)
    assert "Verified Protections" in summary.executive_summary
    assert "unique issue type" in summary.executive_summary

    # Verify HTML & Markdown exports render the new scorecard and verified protections cleanly.
    scan = ScanRun(
        scan_id="SCN-TEST-AMAZON",
        status="completed",
        scope=ScopeConfig(target_url="https://www.amazon.in/", written_authorization_confirmed=True),
        tls_info=tls_info,
        dns_posture=dns_posture,
        assets=assets,
        redirect_graph=redirect_graph,
        findings=findings,
        summary=summary,
    )
    html_out = export_html_report(scan)
    md_out = export_markdown_report(scan)
    assert "5-Pillar Passive Security Scorecard" in html_out
    assert "Verified Protections" in html_out
    assert "## 5-Pillar Scorecard" in md_out
    assert "## Verified Protections" in md_out


@pytest.mark.asyncio
async def test_dojo_vulnerable_scores_f_and_remediated_scores_b_plus_or_higher():
    vuln_app = create_dojo_app("vulnerable")
    pipe_vuln = SentinelPipeline(transport=httpx.ASGITransport(app=vuln_app))
    scan_vuln = await pipe_vuln.run(_make_lab_scope(enable_ai=True))

    rem_app = create_dojo_app("remediated")
    pipe_rem = SentinelPipeline(transport=httpx.ASGITransport(app=rem_app))
    scan_rem = await pipe_rem.run(_make_lab_scope(enable_ai=True))

    assert scan_vuln.summary.security_score < 45.0, (
        f"Expected Dojo Vulnerable < 45 (Grade F), got {scan_vuln.summary.security_score} ({scan_vuln.summary.grade})"
    )
    assert scan_vuln.summary.grade == "F"
    assert len(scan_vuln.summary.pillar_scores) == 5

    assert scan_rem.summary.security_score >= 82.0, (
        f"Expected Dojo Remediated >= 82 (Grade B+/A), got {scan_rem.summary.security_score} ({scan_rem.summary.grade})"
    )
    assert scan_rem.summary.grade in ("B+", "A", "A+")
    assert scan_rem.summary.security_score - scan_vuln.summary.security_score > 40.0


def test_compute_scan_summary_backward_compatible_without_optional_kwargs():
    summary = compute_scan_summary(
        [],
        [],
        requests_sent=0,
        blocked_out_of_scope=0,
        prompt_injections=[],
    )
    assert summary.security_score == 100.0
    assert summary.grade == "A+"
    assert summary.unique_issue_types == 0
    assert len(summary.pillar_scores) == 5
