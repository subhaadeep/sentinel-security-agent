"""Deterministic security check unit tests (TLS, headers, deep CSP, cookies, CORS, DOM)."""

from __future__ import annotations

from sentinel.checks import (
    run_content_dom_checks,
    run_cookie_checks,
    run_header_checks,
    run_redirect_and_cors_checks,
    run_tls_https_checks,
)
from sentinel.checks.cookies import parse_set_cookie
from sentinel.checks.headers import analyze_csp_weaknesses, parse_csp
from sentinel.models import AssetRecord, RedirectHop, Severity, TLSInfo


def test_deep_csp_parser_detects_weaknesses_and_passes_strict_policy():
    weak = parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *")
    weaknesses = analyze_csp_weaknesses(weak)
    assert len(weaknesses) >= 4

    strict = parse_csp(
        "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    assert analyze_csp_weaknesses(strict) == []


def test_header_checks_zero_false_positives_on_hardened_https_page():
    clean_asset = AssetRecord(
        url="https://secure.example/",
        final_url="https://secure.example/",
        status_code=200,
        content_type="text/html; charset=utf-8",
        page_type="html",
        headers={
            "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=(), microphone=()",
        },
    )
    assert run_header_checks([clean_asset]) == []


def test_cookie_redaction_and_flag_detection():
    raw = "session_id=SUPER_SECRET_TOKEN_XYZ; Path=/"
    parsed = parse_set_cookie(raw)
    assert "SUPER_SECRET_TOKEN_XYZ" not in parsed["redacted"]

    asset = AssetRecord(
        url="https://app.example/login",
        final_url="https://app.example/login",
        status_code=200,
        page_type="html",
        set_cookies=[raw, "__Host-prefs=abc; Path=/sub; Domain=app.example"],
    )
    findings = run_cookie_checks([asset])
    check_ids = {f.check_id for f in findings}
    assert {"COOKIE-001", "COOKIE-002", "COOKIE-003", "COOKIE-004"}.issubset(check_ids)
    # Data minimization: secret cookie value must never appear in finding evidence
    for f in findings:
        assert "SUPER_SECRET_TOKEN_XYZ" not in str(f.evidence)


def test_tls_checks_flag_deprecated_protocol_and_expired_cert():
    tls = TLSInfo(
        host="legacy.example",
        port=443,
        https_enabled=True,
        protocol_version="TLSv1.1",
        cipher_name="TLS_RSA_WITH_RC4_128_SHA",
        verified=False,
        days_until_expiry=-5,
        http_redirects_to_https=False,
    )
    findings = run_tls_https_checks("https://legacy.example/", tls)
    cids = {f.check_id for f in findings}
    assert {"TLS-002", "TLS-003", "TLS-004", "TLS-005"}.issubset(cids)


def test_cors_and_protocol_downgrade_redirect():
    asset = AssetRecord(
        url="https://api.example/me",
        final_url="https://api.example/me",
        status_code=200,
        page_type="api_json",
        headers={
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        },
    )
    hops = [
        RedirectHop(
            source_url="https://api.example/old",
            target_url="http://api.example/old",
            status_code=302,
            protocol_downgrade=True,
        )
    ]
    findings = run_redirect_and_cors_checks([asset], hops)
    cids = {f.check_id for f in findings}
    assert "CORS-001" in cids
    assert "REDIR-002" in cids


def test_dom_checks_detect_mixed_content_missing_sri_and_secret_comments():
    asset = AssetRecord(
        url="https://app.example/page",
        final_url="https://app.example/page",
        status_code=200,
        page_type="html",
        body_excerpt="""
        <html><body>
          <script src="http://cdn.external.test/legacy.js"></script>
          <!-- API_KEY=sk_live_secret_9876543210 -->
          <a href="https://other.test" target="_blank">External</a>
          <form method="POST" action="http://app.example/submit">
            <input type="password" name="pw" />
          </form>
        </body></html>
        """,
    )
    findings = run_content_dom_checks([asset])
    cids = {f.check_id for f in findings}
    assert {"DOM-001", "DOM-002", "DOM-003", "DOM-004", "DOM-005", "INFO-003"}.issubset(cids)
    # Secret must be redacted in evidence
    secret_finding = next(f for f in findings if f.check_id == "INFO-003")
    assert secret_finding.severity == Severity.HIGH
    assert "9876543210" not in str(secret_finding.evidence)
