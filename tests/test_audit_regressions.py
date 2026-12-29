"""Regression tests covering all P0/P1/P2 backend, security, engine, API, and CLI fixes."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.exception
import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from sentinel.app import api as api_module
from sentinel.checks.api_surface import run_api_surface_checks
from sentinel.checks.content_dom import run_content_dom_checks
from sentinel.checks.cookies import _classify_cookie, run_cookie_checks
from sentinel.checks.dns_posture import _base_domain, query_crt_sh_subdomains, run_dns_posture_checks
from sentinel.checks.exposure_hygiene import run_exposure_hygiene_checks
from sentinel.checks.headers import analyze_csp_weaknesses, parse_csp, run_header_checks
from sentinel.checks.normalizer import compute_scan_summary, normalize_and_deduplicate
from sentinel.checks.redirects_cors import run_redirect_and_cors_checks
from sentinel.checks.tech_js_intel import _is_outdated_tech, _scan_js_bundle_content
from sentinel.cli import app as cli_app
from sentinel.discovery.crawler import BoundedCrawler
from sentinel.discovery.scope_guard import ScopeGuard, normalize_url
from sentinel.models import (
    ALL_SCAN_MODULES,
    AssetRecord,
    DeepIntel,
    Finding,
    RedirectHop,
    ScanRun,
    ScopeConfig,
    Severity,
    TLSInfo,
)
from sentinel.reporting.html_export import _e
from sentinel.reporting.json_export import export_json_dict
from sentinel.reporting.markdown_export import export_markdown_report
from sentinel.reporting.sarif_export import export_sarif_report
from sentinel.storage.database import DatabaseManager, FindingReviewORM
from sentinel.storage.database import test_database_connection as probe_database_connection
from sentinel.triage.providers import call_llm_provider


def _scope(**overrides) -> ScopeConfig:
    base = dict(
        target_url="https://example.test/",
        allowed_domains=["example.test"],
        allow_localhost=False,
        written_authorization_confirmed=True,
    )
    base.update(overrides)
    return ScopeConfig(**base)


# --- P0-1: INFO-003 Secret Redaction ---
def test_info_003_strictly_redacts_short_passwords_aws_keys_and_bearer_tokens():
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_bearer = "Bearer " + "tok_abc123def456ghi789"
    asset = AssetRecord(
        url="https://app.example/",
        final_url="https://app.example/",
        status_code=200,
        page_type="html",
        body_excerpt=(
            "<html><body>"
            "<!-- password=abc123 -->"
            "<!-- pwd=12345678 -->"
            f"<!-- {fake_aws} -->"
            f"<!-- Authorization: {fake_bearer} -->"
            "</body></html>"
        ),
    )
    findings = run_content_dom_checks([asset])
    info3 = [f for f in findings if f.check_id == "INFO-003"]
    assert len(info3) == 1
    serialized = info3[0].model_dump_json()
    assert "abc123" not in serialized
    assert "12345678" not in serialized
    assert fake_aws not in serialized
    assert "IOSFODNN7EXAM" not in serialized
    assert "tok_abc123def456ghi789" not in serialized
    assert "<redacted:6chars>" in serialized
    assert "AKIA****LE" in serialized


# --- P0-2: ScopeGuard SSRF & IPv6 Normalization + Crawler Redirect Preservation ---
def test_scope_guard_blocks_ipv4_mapped_unspecified_numeric_and_dns_ssrf():
    guard = ScopeGuard(
        _scope(
            allowed_domains=[
                "::ffff:169.254.169.254",
                "::ffff:127.0.0.1",
                "::",
                "0.0.0.0",
                "2130706433",
                "0x7f000001",
                "0177.0.0.1",
                "127.1",
                "rebind.example",
            ],
            allow_localhost=False,
        )
    )
    for bad_url in (
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::]/",
        "http://0.0.0.0/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
    ):
        dec = guard.check_url(bad_url)
        assert dec.allowed is False, f"Expected SSRF URL blocked: {bad_url}"

    # Pre-flight DNS resolution returning link-local metadata IP must be blocked
    fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
    with patch("sentinel.discovery.scope_guard.socket.getaddrinfo", return_value=fake_dns):
        dec = guard.check_url("http://rebind.example/")
        assert dec.allowed is False
        assert "169.254.169.254" in dec.reason


def test_normalize_url_brackets_ipv6_literals_with_and_without_port():
    assert normalize_url("http://[::]/") == "http://[::]/"
    assert normalize_url("http://[::1]:8080/api") == "http://[::1]:8080/api"
    assert normalize_url("https://[2001:db8::1]:443/path") == "https://[2001:db8::1]/path"


@pytest.mark.asyncio
async def test_crawler_http_to_https_redirect_check_preserves_port_and_ipv6():
    seen_urls: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(301, headers={"location": "https://example.test:8443/"})

    guard = ScopeGuard(_scope(allowed_domains=["example.test", "::1"], allow_localhost=True))
    crawler = BoundedCrawler(guard)
    tls_info = TLSInfo(host="example.test", port=8443, https_enabled=True, tls_grade="A")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await crawler._check_http_to_https_redirect(client, "https://example.test:8443/app", tls_info)
        await crawler._check_http_to_https_redirect(client, "https://[::1]:9443/app", tls_info)

    assert "http://example.test:8443/app" in seen_urls
    assert "http://[::1]:9443/app" in seen_urls


# --- P0-3: Cold-start Seeding with deep_scan=True Across Endpoints ---
def test_cold_start_seeding_populates_deep_intel_on_direct_endpoints(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'cold_get.db').as_posix()}"
    client = TestClient(api_module.create_app(database_url=db_url))
    res = client.get("/api/scans/DOJO-BASELINE-VULN")
    assert res.status_code == 200
    data = res.json()
    assert "sensitive_exposure" in data["deep_intel"]["modules_executed"]
    assert "api_surface" in data["deep_intel"]["modules_executed"]

    # Also verify compare, export, and evaluation/latest cold-start independently
    db_url2 = f"sqlite:///{(tmp_path / 'cold_cmp.db').as_posix()}"
    client2 = TestClient(api_module.create_app(database_url=db_url2))
    assert client2.get("/api/compare?baseline_id=DOJO-BASELINE-VULN&retest_id=DOJO-RETEST-FIXED").status_code == 200

    db_url3 = f"sqlite:///{(tmp_path / 'cold_exp.db').as_posix()}"
    client3 = TestClient(api_module.create_app(database_url=db_url3))
    exp = client3.get("/api/scans/DOJO-BASELINE-VULN/export/json")
    assert exp.status_code == 200
    assert "deep_intel" in exp.json()

    db_url4 = f"sqlite:///{(tmp_path / 'cold_eval.db').as_posix()}"
    client4 = TestClient(api_module.create_app(database_url=db_url4))
    ev = client4.get("/api/evaluation/latest")
    assert ev.status_code == 200
    assert ev.json()["evaluation"] is not None

    db_url5 = f"sqlite:///{(tmp_path / 'cold_del.db').as_posix()}"
    client5 = TestClient(api_module.create_app(database_url=db_url5))
    assert client5.delete("/api/scans/DOJO-BASELINE-VULN").status_code == 200


# --- P1-4: Profile Validation & Application + allow_localhost Safety ---
def test_api_rejects_unknown_profile_and_applies_api_surface_modules(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'prof.db').as_posix()}"
    client = TestClient(api_module.create_app(database_url=db_url))

    bad = client.post(
        "/api/scans?wait=true",
        json={
            "target_url": "https://example.test/",
            "written_authorization_confirmed": True,
            "profile": "nonexistent_profile",
        },
    )
    assert bad.status_code == 400
    assert "Unknown scan profile" in bad.json()["detail"]

    captured: list[ScopeConfig] = []

    async def fake_run(self, scope: ScopeConfig, **_kwargs):
        captured.append(scope)
        return ScanRun(scan_id="SCN-MOCK", status="completed", scope=scope)

    with patch("sentinel.pipeline.SentinelPipeline.run", fake_run):
        ok = client.post(
            "/api/scans?wait=true",
            json={
                "target_url": "https://example.test/",
                "written_authorization_confirmed": True,
                "profile": "api_surface",
            },
        )
    assert ok.status_code == 200
    assert len(captured) == 1
    assert "api_surface" in captured[0].effective_scan_modules()
    assert "sensitive_exposure" in captured[0].effective_scan_modules()
    assert captured[0].check_dns_posture is False
    assert captured[0].max_pages == 20

    # Must NEVER silently escalate allow_localhost from lab_controlled profile
    with patch("sentinel.pipeline.SentinelPipeline.run", fake_run):
        lab = client.post(
            "/api/scans?wait=true",
            json={
                "target_url": "https://example.test/",
                "written_authorization_confirmed": True,
                "profile": "lab_controlled",
            },
        )
    assert lab.status_code == 200
    assert captured[-1].allow_localhost is False


# --- P1-5: Rescore & Review Preserve Passed Controls + Atomic Cleanup ---
def test_rescore_and_review_preserve_all_passed_controls_and_cleanup_reviews(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'review.db').as_posix()}"
    client = TestClient(api_module.create_app(database_url=db_url))

    # Create a Dojo deep scan with populated DeepIntel and TLS
    scan_res = client.post(
        "/api/scans/dojo?wait=true",
        json={"mode": "remediated", "deep_scan": True},
    )
    assert scan_res.status_code == 200
    scan_data = scan_res.json()
    scan_id = scan_data["scan_id"]
    before_controls = {c["control_id"] for c in scan_data["summary"]["passed_controls"]}
    assert "EXP-NO-GIT-ENV" in before_controls or "TECH-NO-JS-SECRETS" in before_controls or "TLS-1.2+" in before_controls

    # Rescore must preserve passed controls
    rescored = client.post(f"/api/scans/{scan_id}/rescore")
    assert rescored.status_code == 200
    after_rescore_controls = {c["control_id"] for c in rescored.json()["summary"]["passed_controls"]}
    assert before_controls == after_rescore_controls

    # Review must preserve passed controls and regenerate summary
    fid = scan_data["findings"][0]["finding_id"]
    rev = client.patch(
        f"/api/scans/{scan_id}/findings/{fid}/review",
        json={"status": "false_positive", "reviewer_notes": "Confirmed benign", "reviewed_by": "QA"},
    )
    assert rev.status_code == 200
    after_review_controls = {c["control_id"] for c in rev.json()["summary"]["passed_controls"]}
    assert before_controls.issubset(after_review_controls)

    # Deleting scan must also delete orphaned FindingReviewORM rows
    assert client.delete(f"/api/scans/{scan_id}").status_code == 200
    db = DatabaseManager(database_url=db_url)
    with db.session() as session:
        remaining = session.query(FindingReviewORM).filter_by(scan_id=scan_id).all()
        assert remaining == []


# --- P1-6: DB Test Probe Hardening ---
def test_db_probe_rejects_bad_schemes_metadata_and_serverless_sqlite(monkeypatch, tmp_path):
    assert probe_database_connection("mysql://user:pass@example.com/db")["ok"] is False
    assert probe_database_connection("postgresql://u:p@169.254.169.254/db")["ok"] is False
    assert probe_database_connection("postgresql://u:p@[::]/db")["ok"] is False

    monkeypatch.setenv("VERCEL", "1")
    outside = tmp_path / "should_not_create" / "test.db"
    # In pytest tmp_path may be under /tmp on macOS, so test an explicit non-tmp path
    bad_sqlite = "sqlite:////etc/sentinel_probe_forbidden.db"
    res = probe_database_connection(bad_sqlite)
    assert res["ok"] is False
    assert "serverless" in res["message"].lower()
    assert not outside.exists()


# --- P1-7: serve_spa Path Traversal Containment ---
def test_serve_spa_blocks_path_traversal(tmp_path):
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "index.html").write_text("<html>SPA</html>", encoding="utf-8")
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    with patch.object(api_module, "STATIC_DIR", static_dir):
        app = api_module.create_app(database_url=f"sqlite:///{(tmp_path / 'spa.db').as_posix()}")
        client = TestClient(app)
        # Normal root serves SPA
        assert client.get("/").status_code == 200
        # Traversal attempt cannot leak secret.txt
        resp = client.get("/%2e%2e/secret.txt")
        assert "TOP_SECRET" not in resp.text
        assert resp.status_code in (400, 404)


# --- P1-8 & P2: Exports (JSON deep_intel, HTML _e(0), MD escaping, SARIF security-severity) ---
def test_exporters_deep_intel_zero_escape_md_tables_and_sarif_severity():
    f_crit = Finding(
        finding_id="F-0001",
        asset="https://example.test/",
        check_id="EXPOSURE-002",
        title="Leak | Check\nLine2",
        severity=Severity.CRITICAL,
        confidence=0.99,
        impact="Critical impact",
        recommendation="Fix it",
    )
    scan = ScanRun(
        scan_id="SCN-EXP-1",
        status="completed",
        scope=_scope(),
        deep_intel=DeepIntel(modules_executed=list(ALL_SCAN_MODULES), waf_cdn=["Cloudflare"]),
        findings=[f_crit],
    )
    scan.summary = compute_scan_summary(
        [f_crit],
        [],
        requests_sent=1,
        blocked_out_of_scope=0,
        prompt_injections=[],
        deep_intel=scan.deep_intel,
    )

    j = export_json_dict(scan)
    assert j["deep_intel"]["waf_cdn"] == ["Cloudflare"]
    assert len(j["deep_intel"]["modules_executed"]) == 8

    assert _e(0) == "0"
    assert _e(None) == ""

    scan.summary.passed_controls[0].detail = "Contains | pipe\nand newline"
    md = export_markdown_report(scan)
    assert "Contains \\| pipe and newline" in md

    sarif = json.loads(export_sarif_report(scan))
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "9.0"


# --- P1-9: Deduplication Severity Precedence ---
def test_dedup_never_downgrades_severity_for_higher_confidence():
    high_sev = Finding(
        finding_id="TMP",
        asset="https://example.test/",
        check_id="TEST-001",
        title="Same Issue",
        severity=Severity.CRITICAL,
        confidence=0.90,
        fingerprint="same-fp",
        impact="crit",
        recommendation="fix",
    )
    low_sev = Finding(
        finding_id="TMP",
        asset="https://example.test/",
        check_id="TEST-001",
        title="Same Issue",
        severity=Severity.LOW,
        confidence=0.99,
        fingerprint="same-fp",
        impact="low",
        recommendation="fix",
    )
    out = normalize_and_deduplicate([high_sev, low_sev])
    assert len(out) == 1
    assert out[0].severity == Severity.CRITICAL


# --- P1-10: Scan Engine False-Positive Fixes ---
def test_csp_nonce_hash_strict_dynamic_and_403_404_headers_and_xfo():
    nonce_csp = parse_csp(
        "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-inline' *; object-src 'none'; base-uri 'none'"
    )
    assert analyze_csp_weaknesses(nonce_csp) == []

    hash_csp = parse_csp(
        "default-src 'self'; script-src 'sha256-abcdef=' 'unsafe-inline'; object-src 'none'; base-uri 'self'"
    )
    assert analyze_csp_weaknesses(hash_csp) == []

    err_404 = AssetRecord(url="https://example.test/missing", final_url="https://example.test/missing", status_code=404, page_type="html")
    err_403 = AssetRecord(url="https://example.test/waf", final_url="https://example.test/waf", status_code=403, page_type="html")
    assert run_header_checks([err_404, err_403]) == []

    bad_xfo = AssetRecord(
        url="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        page_type="html",
        headers={
            "x-frame-options": "INVALID",
            "content-security-policy": "default-src 'self'; frame-ancestors *; object-src 'none'; base-uri 'none'",
        },
    )
    findings = run_header_checks([bad_xfo])
    assert any(f.check_id == "WEB-HEADER-004" for f in findings)
    summary = compute_scan_summary(findings, [bad_xfo], requests_sent=1, blocked_out_of_scope=0, prompt_injections=[])
    assert "HDR-CLICKJACK" not in {c.control_id for c in summary.passed_controls}


@pytest.mark.asyncio
async def test_exposure_002_and_003_reduce_false_positives():
    app = httpx.MockTransport(
        lambda req: (
            httpx.Response(200, text="STATUS=OK\n", headers={"content-type": "text/plain"})
            if req.url.path == "/.env"
            else httpx.Response(200, json={"status": "UP"})
            if req.url.path == "/actuator/health"
            else httpx.Response(404)
        )
    )
    guard = ScopeGuard(_scope(target_url="https://example.test/", allow_localhost=False))
    findings, _ = await run_exposure_hygiene_checks("https://example.test/", guard, transport=app)
    ids = {f.check_id for f in findings}
    assert "EXPOSURE-002" not in ids
    assert "EXPOSURE-003" not in ids


@pytest.mark.asyncio
async def test_api_004_ignores_404_json_errors_and_api_001_downgrades_put_delete():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "OPTIONS":
            return httpx.Response(204, headers={"Allow": "GET, POST, PUT, DELETE, OPTIONS"})
        if req.url.path in ("/graphql", "/api/graphql"):
            return httpx.Response(404, json={"errors": [{"message": "Not Found"}]})
        return httpx.Response(404)

    api_asset = AssetRecord(
        url="https://example.test/api/items",
        final_url="https://example.test/api/items",
        status_code=200,
        page_type="api_json",
        headers={"X-RateLimit-Limit": "100", "X-Debug-Token": "abc"},
    )
    guard = ScopeGuard(_scope())
    findings, _ = await run_api_surface_checks("https://example.test/", [api_asset], guard, transport=httpx.MockTransport(handler))
    assert not any(f.check_id == "API-004" for f in findings)
    assert not any(f.check_id == "API-006" for f in findings)
    assert any(f.check_id == "API-005" for f in findings)
    api1 = [f for f in findings if f.check_id == "API-001"]
    assert api1 and all(f.severity == Severity.INFO for f in api1)


def test_dns_apex_domain_timeout_handling_and_crt_sh_byte_cap():
    assert _base_domain("app.example.com") == "example.com"
    assert _base_domain("www.shop.example.co.uk") == "example.co.uk"
    assert _base_domain("api.portal.example.co.in") == "example.co.in"
    assert _base_domain("sub.example.com.au") == "example.com.au"

    with patch("sentinel.checks.dns_posture.dns.resolver.Resolver") as mock_cls:
        mock_cls.return_value.resolve.side_effect = dns.exception.Timeout()
        posture, findings = run_dns_posture_checks("https://app.example.com/", enabled=True)
    assert posture["domain"] == "example.com"
    assert posture["errors"]
    assert findings == []

    # Oversized crt.sh response returns [] safely
    huge = b"[" + (b'{"name_value":"a.example.com"},' * 25000) + b"]"
    with patch("sentinel.checks.dns_posture.httpx.Client") as mock_client_cls:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.iter_bytes.return_value = [huge]
        mock_stream = MagicMock()
        mock_stream.__enter__.return_value = mock_resp
        mock_client = MagicMock()
        mock_client.stream.return_value = mock_stream
        mock_client_cls.return_value.__enter__.return_value = mock_client
        assert query_crt_sh_subdomains("example.com", timeout=10.0) == []


def test_tech_outdated_patch_missing_and_react_boilerplate():
    assert _is_outdated_tech("Apache", "2.4") is None
    assert _is_outdated_tech("Apache", "2.4.49") is not None
    assert _is_outdated_tech("Lodash", "4.17") is None
    assert _is_outdated_tech("Lodash", "4.17.15") is not None
    findings, _, _, _ = _scan_js_bundle_content(
        "https://example.test/assets/react-dom.production.min.js",
        "function render(){return {dangerouslySetInnerHTML:{__html:'x'}}}",
        tech_stack=[],
    )
    assert not any(f.check_id == "TECH-004" for f in findings)


def test_cookie_token_boundaries_and_secure_prefix():
    assert _classify_cookie("visited") == "general"
    assert _classify_cookie("aside") == "general"
    assert _classify_cookie("author") == "general"
    assert _classify_cookie("connect.sid") == "session_auth"
    assert _classify_cookie("PHPSESSID") == "session_auth"

    asset = AssetRecord(
        url="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        page_type="html",
        set_cookies=["__Secure-prefs=1; Path=/; HttpOnly; SameSite=Lax"],
    )
    findings = run_cookie_checks([asset])
    assert any(f.check_id == "COOKIE-004" and "__Secure-" in f.title for f in findings)


def test_normalizer_tls005_and_ai_sec_001_and_p2_redir_dom():
    tls = TLSInfo(host="example.test", https_enabled=True, protocol_version="TLSv1.3", verified=True, days_until_expiry=10)
    tls_005 = Finding(
        finding_id="F-1", asset="https://example.test/", check_id="TLS-005",
        title="Cert expiring soon", severity=Severity.LOW, confidence=0.95, impact="exp", recommendation="renew",
    )
    ai_001 = Finding(
        finding_id="F-2", asset="https://example.test/", check_id="AI-SEC-001",
        title="PI", severity=Severity.INFO, confidence=0.9, impact="pi", recommendation="rev",
    )
    summary = compute_scan_summary([tls_005, ai_001], [], requests_sent=1, blocked_out_of_scope=0, prompt_injections=[], tls_info=tls)
    control_ids = {c.control_id for c in summary.passed_controls}
    assert "TLS-CERT" not in control_ids
    assert not any("0 payload(s)" in c.detail for c in summary.passed_controls)

    redir_findings = run_redirect_and_cors_checks(
        [],
        [RedirectHop(source_url="https://example.test/a", target_url="https://example.test/logout", status_code=302, blocked=True, block_reason="Path '/logout' matches excluded path rule '/logout'")],
    )
    assert redir_findings[0].evidence["same_host_excluded_path"] is True
    assert "external host" not in redir_findings[0].impact.lower()

    dom_asset = AssetRecord(
        url="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        page_type="html",
        body_excerpt=(
            '<a href="mailto:hi@example.test" target="_blank">Email</a>'
            '<a href="tel:+123" target="_blank">Call</a>'
            '<a href="https://example.test/same" target="_blank">Same</a>'
            '<a href="javascript:void(0)" target="_blank">JS</a>'
        ),
    )
    assert not any(f.check_id == "DOM-005" for f in run_content_dom_checks([dom_asset]))


# --- P1-11: ZAP Malformed JSON -> 400 & Unique IDs ---
def test_zap_import_handles_malformed_payloads_with_400_and_unique_ids(tmp_path):
    client = TestClient(api_module.create_app(database_url=f"sqlite:///{(tmp_path / 'zap.db').as_posix()}"))
    for bad_json in (b"[]", b'"str"', b"123", b'{"site": "not_a_list"}'):
        res = client.post("/api/zap/import", files={"file": ("bad.json", bad_json, "application/json")})
        assert res.status_code == 400

    valid_payload = json.dumps(
        {
            "site": [
                {
                    "@name": "https://approved.example",
                    "alerts": [{"pluginid": "10038", "name": "CSP Missing", "count": "not-a-number", "instances": [{"uri": "https://approved.example/"}]}],
                }
            ]
        }
    ).encode("utf-8")
    r1 = client.post("/api/zap/import", files={"file": ("z1.json", valid_payload, "application/json")})
    r2 = client.post("/api/zap/import", files={"file": ("z2.json", valid_payload, "application/json")})
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["scan_id"] != r2.json()["scan_id"]


# --- P1-12: Gemini Header Auth & Fallback Warning Logging ---
@pytest.mark.asyncio
async def test_gemini_uses_header_not_query_param_and_logs_fallback(caplog):
    from sentinel.config import Settings

    settings = Settings(GEMINI_API_KEY="fake_" + "gemini_key_123456")
    finding = Finding(
        finding_id="F-0001", asset="https://example.test/", check_id="WEB-HEADER-001",
        title="Missing CSP", severity=Severity.MEDIUM, confidence=0.95, impact="imp", recommendation="rec",
    )
    captured: dict[str, object] = {}

    async def fake_post(self, url, **kwargs):
        captured["url"] = url
        captured["headers"] = kwargs.get("headers", {})
        raise httpx.HTTPStatusError("429 Too Many Requests", request=httpx.Request("POST", url), response=httpx.Response(429))

    with patch("sentinel.triage.providers.httpx.AsyncClient.post", new=fake_post), caplog.at_level("WARNING"):
        _, _, prov, _ = await call_llm_provider(settings, "gemini", "gemini-2.5-flash", finding, {"header": "CSP"})

    assert "key=" not in str(captured["url"])
    assert captured["headers"]["x-goog-api-key"] == settings.gemini_api_key
    assert prov == "deterministic_baseline"
    assert any("falling back to deterministic baseline" in rec.message for rec in caplog.records)


# --- P1-13: CLI Profiles & --scope-file ---
def test_cli_profiles_command_and_scope_file_validation(tmp_path: Path):
    runner = CliRunner()
    prof_res = runner.invoke(cli_app, ["profiles"])
    assert prof_res.exit_code == 0
    assert "api_surface" in prof_res.stdout
    assert "deep_scan" in prof_res.stdout

    missing_res = runner.invoke(cli_app, ["scan", "--scope-file", str(tmp_path / "does_not_exist.yaml")])
    assert missing_res.exit_code == 2
    assert "not found" in missing_res.stdout.lower()

    scope_yaml = tmp_path / "scope.yaml"
    scope_yaml.write_text(
        "target_url: http://127.0.0.1:8099/\nallow_localhost: true\nwritten_authorization_confirmed: false\n",
        encoding="utf-8",
    )
    # Standalone --scope-file without -t should parse and hit the authorization gate (not missing -t error)
    standalone_res = runner.invoke(cli_app, ["scan", "--scope-file", str(scope_yaml)])
    assert standalone_res.exit_code == 2
    assert "BLOCKED:" in standalone_res.stdout


# --- P2: SSE Terminates Cleanly for Unknown Scan ID ---
def test_sse_stream_terminates_for_unknown_scan_id(tmp_path):
    client = TestClient(api_module.create_app(database_url=f"sqlite:///{(tmp_path / 'sse.db').as_posix()}"))
    with client.stream("GET", "/api/scans/DOES-NOT-EXIST/stream") as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    assert "stream_end" in body
    assert "scan_error" in body
