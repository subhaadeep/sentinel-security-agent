"""Comprehensive tests for Deep Scan mode and all 8 modular security engines."""

from __future__ import annotations

import datetime
import json
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlparse

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from fixtures.dojo_app import create_dojo_app
from sentinel.checks import (
    CHECK_REGISTRY,
    compute_scan_summary,
    run_api_surface_checks,
    run_dns_posture_checks,
    run_exposure_hygiene_checks,
    run_tech_js_intel_checks,
    run_tls_https_checks,
)
from sentinel.config import load_scan_profiles
from sentinel.discovery.crawler import (
    _create_verified_ssl_context,
    _populate_crypto_fields,
    compute_tls_grade,
)
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.evaluation import _make_lab_scope
from sentinel.models import (
    ALL_SCAN_MODULES,
    AssetRecord,
    DeepIntel,
    ScopeConfig,
    Severity,
    TLSInfo,
)
from sentinel.pipeline import SentinelPipeline
from sentinel.reporting import export_html_report, export_markdown_report


def _build_lab_guard(target: str = "http://127.0.0.1:8099/", *, max_requests: int = 80) -> ScopeGuard:
    scope = ScopeConfig(
        target_url=target,
        allowed_domains=["127.0.0.1"],
        allow_localhost=True,
        written_authorization_confirmed=True,
        max_requests=max_requests,
        rate_limit_rps=100.0,
        timeout_seconds=3.0,
    )
    return ScopeGuard(scope)


def _generate_self_signed_der(key_bits: int, hash_alg: hashes.HashAlgorithm) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hash_alg)
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_profiles_and_module_resolution():
    profiles = load_scan_profiles()
    assert "deep_scan" in profiles
    assert "api_surface" in profiles
    assert profiles["deep_scan"]["deep_scan"] is True
    assert set(profiles["deep_scan"]["scan_modules"]) == set(ALL_SCAN_MODULES)
    assert len(ALL_SCAN_MODULES) == 8

    cfg_default = ScopeConfig(target_url="https://example.com/")
    assert len(cfg_default.effective_scan_modules()) == 6
    assert "sensitive_exposure" not in cfg_default.effective_scan_modules()
    assert "api_surface" not in cfg_default.effective_scan_modules()

    cfg_deep = ScopeConfig(target_url="https://example.com/", deep_scan=True)
    assert set(cfg_deep.effective_scan_modules()) == set(ALL_SCAN_MODULES)

    cfg_profile = ScopeConfig(target_url="https://example.com/", profile="deep_scan")
    assert set(cfg_profile.effective_scan_modules()) == set(ALL_SCAN_MODULES)

    cfg_custom = ScopeConfig(
        target_url="https://example.com/",
        scan_modules=["tls_crypto", "api_surface", "invalid_unknown_module"],
    )
    assert cfg_custom.effective_scan_modules() == ["tls_crypto", "api_surface"]


def test_registry_contains_all_new_check_ids():
    expected_ids = [
        "TLS-006",
        "EXPOSURE-001",
        "EXPOSURE-002",
        "EXPOSURE-003",
        "EXPOSURE-004",
        "EXPOSURE-005",
        "EXPOSURE-006",
        "API-001",
        "API-002",
        "API-003",
        "API-004",
        "API-005",
        "API-006",
        "TECH-001",
        "TECH-002",
        "TECH-003",
        "TECH-004",
        "DNS-004",
        "DNS-005",
        "DNS-006",
    ]
    for cid in expected_ids:
        assert cid in CHECK_REGISTRY, f"Missing compliance registry entry for {cid}"
        mapping = CHECK_REGISTRY[cid]
        assert mapping.owasp_top10_2025
        assert mapping.owasp_wstg
        assert mapping.iso27001_2022
        assert mapping.nist_csf_2
        assert mapping.cwe_id.startswith("CWE-")


def test_tls_crypto_inspection_grading_and_tls006():
    # Strong RSA-2048 SHA-256 cert with TLS 1.3 + h2 => Grade A+, zero TLS-006
    strong_der = _generate_self_signed_der(2048, hashes.SHA256())
    strong_info = TLSInfo(
        host="strong.example",
        https_enabled=True,
        protocol_version="TLSv1.3",
        cipher_name="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        verified=True,
        days_until_expiry=180,
        http_redirects_to_https=True,
        alpn_protocol="h2",
    )
    _populate_crypto_fields(strong_info, strong_der)
    strong_info.tls_grade = compute_tls_grade(strong_info)
    assert strong_info.key_algorithm == "RSA"
    assert strong_info.key_bits == 2048
    assert strong_info.signature_algorithm == "SHA256"
    assert strong_info.tls_grade == "A+"
    assert not [f for f in run_tls_https_checks("https://strong.example/", strong_info) if f.check_id == "TLS-006"]

    # Weak RSA-1024 cert => Grade F + TLS-006
    weak_der = _generate_self_signed_der(1024, hashes.SHA256())
    weak_info = TLSInfo(
        host="weak.example",
        https_enabled=True,
        protocol_version="TLSv1.2",
        cipher_name="ECDHE-RSA-AES128-GCM-SHA256",
        cipher_bits=128,
        verified=True,
        days_until_expiry=180,
        http_redirects_to_https=True,
        alpn_protocol="http/1.1",
    )
    _populate_crypto_fields(weak_info, weak_der)
    weak_info.signature_algorithm = "SHA1"
    weak_info.tls_grade = compute_tls_grade(weak_info)
    assert weak_info.key_bits == 1024
    assert weak_info.tls_grade == "F"
    tls_findings = run_tls_https_checks("https://weak.example/", weak_info)
    tls006 = [f for f in tls_findings if f.check_id == "TLS-006"]
    assert len(tls006) == 1
    assert tls006[0].severity == Severity.HIGH
    assert "SHA1" in tls006[0].title
    assert "1024" in tls006[0].title

    # TLS 1.2 without h2 => Grade A; expiring soon => Grade B; TLS 1.1 => Grade C
    assert compute_tls_grade(TLSInfo(host="a.example", https_enabled=True, protocol_version="TLSv1.2", verified=True, days_until_expiry=90)) == "A"
    assert compute_tls_grade(TLSInfo(host="b.example", https_enabled=True, protocol_version="TLSv1.2", verified=True, days_until_expiry=10)) == "B"
    assert compute_tls_grade(TLSInfo(host="c.example", https_enabled=True, protocol_version="TLSv1.1", verified=True, days_until_expiry=90)) == "C"
    assert compute_tls_grade(TLSInfo(host="f.example", https_enabled=False)) == "F"


def test_create_verified_ssl_context_uses_certifi_bundle_and_falls_back():
    fake_certifi = SimpleNamespace(where=lambda: "/custom/ca-bundle.pem")
    with (
        patch("sentinel.discovery.crawler.certifi", fake_certifi),
        patch("sentinel.discovery.crawler.ssl.create_default_context") as mock_ctx,
    ):
        _create_verified_ssl_context()
        mock_ctx.assert_called_once_with(cafile="/custom/ca-bundle.pem")

    with (
        patch("sentinel.discovery.crawler.certifi", None),
        patch("sentinel.discovery.crawler.ssl.create_default_context") as mock_ctx,
    ):
        _create_verified_ssl_context()
        mock_ctx.assert_called_once_with()


@pytest.mark.asyncio
async def test_exposure_hygiene_detects_real_signatures_and_redacts_secrets():
    app = FastAPI()
    super_secret = "SuperRealSecretDatabasePassword9988"

    @app.get("/.git/HEAD", response_class=PlainTextResponse)
    async def git_head():
        return PlainTextResponse("ref: refs/heads/production\n")

    @app.get("/.env", response_class=PlainTextResponse)
    async def dotenv():
        return PlainTextResponse(f"APP_ENV=production\nDB_PASSWORD={super_secret}\n")

    @app.get("/actuator/env")
    async def actuator_env():
        return JSONResponse({"activeProfiles": ["prod"], "propertySources": []})

    @app.get("/actuator/health")
    async def actuator_health():
        return JSONResponse({"status": "UP"})

    @app.get("/phpinfo.php", response_class=HTMLResponse)
    async def phpinfo():
        return HTMLResponse("<html><body><h1>PHP Version 8.2</h1><td>php.ini</td></body></html>")

    @app.get("/server-status", response_class=HTMLResponse)
    async def server_status():
        return HTMLResponse("<html><body><h1>Apache Server Status for localhost</h1></body></html>")

    @app.get("/debug/vars")
    async def debug_vars():
        return JSONResponse({"cmdline": ["app"], "memstats": {"Alloc": 100}})

    @app.get("/assets/bundle.js.map")
    async def sourcemap():
        return JSONResponse({"version": 3, "sources": ["src/index.ts"], "mappings": "AAAA"})

    @app.get("/.DS_Store")
    async def ds_store():
        return Response(content=b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00", media_type="application/octet-stream")

    @app.get("/.well-known/openid-configuration")
    async def oidc():
        return JSONResponse({"issuer": "https://auth.example", "jwks_uri": "https://auth.example/.well-known/jwks.json"})

    @app.get("/.well-known/jwks.json")
    async def jwks():
        return JSONResponse({"keys": [{"kty": "RSA", "kid": "1"}]})

    dir_asset = AssetRecord(
        url="http://127.0.0.1:8099/uploads/",
        final_url="http://127.0.0.1:8099/uploads/",
        status_code=200,
        content_type="text/html",
        page_type="html",
        body_excerpt='<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><a href="a.txt">a.txt</a></body></html>',
    )

    guard = _build_lab_guard()
    findings, intel = await run_exposure_hygiene_checks(
        "http://127.0.0.1:8099/",
        guard,
        assets=[dir_asset],
        discovered_source_maps=[
            "http://127.0.0.1:8099/assets/bundle.js.map",
            "https://evil-external.example/leak.js.map",  # Must be ignored by ScopeGuard!
        ],
        transport=httpx.ASGITransport(app=app),
    )

    ids = {f.check_id for f in findings}
    assert {"EXPOSURE-001", "EXPOSURE-002", "EXPOSURE-003", "EXPOSURE-004", "EXPOSURE-005", "EXPOSURE-006"}.issubset(ids)
    assert intel["checked_git_env"] is True
    assert intel["source_maps_found"] == ["http://127.0.0.1:8099/assets/bundle.js.map"]

    # Strict redaction check on EXPOSURE-002
    env_finding = next(f for f in findings if f.check_id == "EXPOSURE-002")
    assert super_secret not in env_finding.model_dump_json()
    assert env_finding.evidence["secrets_redacted"] is True
    assert "DB_PASSWORD" in env_finding.evidence["keys_detected"]
    assert env_finding.severity == Severity.CRITICAL

    # External source map URL must never have been probed
    assert not any("evil-external.example" in f.asset for f in findings)


@pytest.mark.asyncio
async def test_spa_html_200_fallbacks_produce_zero_false_positives():
    spa = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @spa.get("/{full_path:path}")
    async def spa_get_catchall(full_path: str):
        return HTMLResponse(
            "<!DOCTYPE html><html><head><title>My SPA</title></head><body><div id='root'>App</div></body></html>"
        )

    @spa.options("/{full_path:path}")
    async def spa_options_catchall(full_path: str):
        return HTMLResponse(
            "<!DOCTYPE html><html><head><title>My SPA</title></head><body><div id='root'>App</div></body></html>"
        )

    guard = _build_lab_guard()
    exp_findings, exp_intel = await run_exposure_hygiene_checks(
        "http://127.0.0.1:8099/",
        guard,
        discovered_source_maps=["http://127.0.0.1:8099/static/main.js.map"],
        transport=httpx.ASGITransport(app=spa),
    )
    assert exp_findings == []
    assert exp_intel["source_maps_found"] == []

    api_findings, api_intel = await run_api_surface_checks(
        "http://127.0.0.1:8099/",
        [],
        guard,
        transport=httpx.ASGITransport(app=spa),
    )
    assert api_findings == []
    assert api_intel["api_docs_found"] == []
    assert api_intel["graphql_endpoints"] == []


@pytest.mark.asyncio
async def test_api_surface_checks_cover_all_six_rules():
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @app.options("/api/v1/users")
    async def users_opt():
        return Response(status_code=204, headers={"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})

    @app.get("/api/v1/users")
    async def users_get(request: Request):
        origin = request.headers.get("origin")
        headers = {}
        if origin:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        return JSONResponse({"users": []}, headers=headers)

    @app.get("/openapi.json")
    async def openapi():
        return JSONResponse(
            {
                "openapi": "3.1.0",
                "paths": {f"/api/r{i}": {"get": {}} for i in range(6)},
            }
        )

    @app.get("/graphql")
    async def graphql():
        return JSONResponse({"data": {"__typename": "Query"}})

    api_asset = AssetRecord(
        url="http://127.0.0.1:8099/api/v1/users",
        final_url="http://127.0.0.1:8099/api/v1/users",
        status_code=200,
        content_type="application/json",
        page_type="api_json",
        headers={"x-debug-token": "abc123"},
        body_excerpt='{"error": "Traceback (most recent call last):"}',
    )
    guard = _build_lab_guard()
    findings, intel = await run_api_surface_checks(
        "http://127.0.0.1:8099/",
        [api_asset],
        guard,
        transport=httpx.ASGITransport(app=app),
    )
    ids = {f.check_id for f in findings}
    assert {"API-001", "API-002", "API-003", "API-004", "API-005", "API-006"}.issubset(ids)
    assert "TRACE" in intel["allowed_methods"]
    assert "http://127.0.0.1:8099/openapi.json" in intel["api_docs_found"]
    assert "http://127.0.0.1:8099/graphql" in intel["graphql_endpoints"]

    api002 = next(f for f in findings if f.check_id == "API-002")
    assert api002.severity == Severity.HIGH
    api003 = next(f for f in findings if f.check_id == "API-003")
    assert api003.severity == Severity.MEDIUM  # >= 5 paths


@pytest.mark.asyncio
async def test_tech_js_intel_fingerprints_redacts_secrets_and_skips_clean_bundles():
    fake_stripe = "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
    fake_ghp = "ghp_" + "1234567890abcdefghijklmnopqr"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    app = FastAPI()

    @app.get("/assets/dirty.js")
    async def dirty_js():
        js = (
            f"const s = '{fake_stripe}';\n"
            f"const g = '{fake_ghp}';\n"
            f"const a = '{fake_aws}';\n"
            "fetch('/api/v2/billing');\n"
            "window.parent.postMessage(payload, '*');\n"
            "//# sourceMappingURL=/assets/dirty.js.map\n"
        )
        return Response(content=js, media_type="application/javascript")

    @app.get("/assets/clean.js")
    async def clean_js():
        return Response(content='export const greet = (name) => `Hello ${name}`;', media_type="application/javascript")

    html_asset = AssetRecord(
        url="http://127.0.0.1:8099/",
        final_url="http://127.0.0.1:8099/",
        status_code=200,
        content_type="text/html",
        page_type="html",
        headers={"server": "Apache/2.4.49", "cf-ray": "12345-BOM", "x-powered-by": "Express/4.17.1"},
        body_excerpt=(
            "<html><head>"
            '<script src="/assets/dirty.js"></script>'
            '<script src="/assets/clean.js"></script>'
            '<script src="https://cdn.example/jquery-2.2.4.min.js"></script>'
            '<script src="https://cdn.example/lodash-4.17.15.min.js"></script>'
            '<script src="https://evil.example/remote.js"></script>'
            "</head><body></body></html>"
        ),
    )

    guard = _build_lab_guard()
    findings, intel = await run_tech_js_intel_checks(
        "http://127.0.0.1:8099/",
        [html_asset],
        guard,
        fetch_bundles=True,
        transport=httpx.ASGITransport(app=app),
    )

    assert "Cloudflare" in intel["waf_cdn"]
    names = {t.name for t in intel["tech_stack"]}
    assert {"Cloudflare", "Apache", "Express", "jQuery", "Lodash"}.issubset(names)
    assert intel["js_bundles_inspected"] == 2  # External remote.js excluded
    assert "/api/v2/billing" in intel["js_endpoints"]
    assert "http://127.0.0.1:8099/assets/dirty.js.map" in intel["source_maps_discovered"]

    ids = {f.check_id for f in findings}
    assert {"TECH-001", "TECH-002", "TECH-003", "TECH-004"}.issubset(ids)

    # Zero findings attributable to clean.js
    assert not [f for f in findings if f.asset.endswith("/assets/clean.js")]

    # Strict redaction: none of the full fake secrets may appear in serialized findings
    serialized = json.dumps([f.model_dump(mode="json") for f in findings])
    assert fake_stripe not in serialized
    assert fake_ghp not in serialized
    assert fake_aws not in serialized

    tech004 = next(f for f in findings if f.check_id == "TECH-004")
    assert tech004.evidence["manual_verification"] is True


def test_dns_posture_extended_rules_and_ct_lookup():
    class FakeAnswer(list):
        pass

    def fake_resolve(name: str, rtype: str):
        if name == "example.org" and rtype == "TXT":
            return [SimpleNamespace(strings=[b"v=spf1 include:_spf.mail.org +all"])]
        if name == "_dmarc.example.org" and rtype == "TXT":
            return [SimpleNamespace(strings=[b"v=DMARC1; p=none; rua=mailto:dmarc@example.org"])]
        if name == "example.org" and rtype == "MX":
            return [SimpleNamespace(to_text=lambda: "10 mail.example.org.")]
        if name == "example.org" and rtype == "NS":
            return [SimpleNamespace(to_text=lambda: "ns1.example.org.")]
        raise Exception("NXDOMAIN")

    with (
        patch("sentinel.checks.dns_posture.dns.resolver.Resolver") as mock_res_cls,
        patch(
            "sentinel.checks.dns_posture.query_crt_sh_subdomains",
            return_value=["api.example.org", "www.example.org"],
        ),
    ):
        mock_res = mock_res_cls.return_value
        mock_res.resolve.side_effect = fake_resolve
        posture, findings = run_dns_posture_checks("https://www.example.org/", enabled=True, deep_scan=True)

    ids = {f.check_id for f in findings}
    assert {"DNS-003", "DNS-004", "DNS-005", "DNS-006"}.issubset(ids)
    assert "DNS-001" not in ids
    assert "DNS-002" not in ids
    assert posture["ct_subdomains"] == ["api.example.org", "www.example.org"]
    assert posture["mx"] == ["10 mail.example.org."]
    assert posture["ns"] == ["ns1.example.org."]
    assert posture["dnssec"] is False


def test_new_passed_controls_appear_when_verified():
    di = DeepIntel(
        waf_cdn=["CloudFront"],
        js_bundles_inspected=3,
        modules_executed=list(ALL_SCAN_MODULES),
    )
    dns_posture = {
        "domain": "amazon.in",
        "spf": ["v=spf1 -all"],
        "dmarc": ["v=DMARC1; p=reject"],
    }
    summary = compute_scan_summary(
        [],
        [],
        requests_sent=10,
        blocked_out_of_scope=0,
        prompt_injections=[],
        dns_posture=dns_posture,
        deep_intel=di,
    )
    passed_ids = {c.control_id for c in summary.passed_controls}
    assert {"EXP-NO-GIT-ENV", "DNS-DMARC-STRICT", "EDGE-WAF-CDN", "TECH-NO-JS-SECRETS"}.issubset(passed_ids)


@pytest.mark.asyncio
async def test_full_deep_scan_pipeline_on_dojo_vulnerable_and_remediated():
    deep_scope = _make_lab_scope(enable_ai=True).model_copy(
        update={
            "profile": "deep_scan",
            "deep_scan": True,
            "max_requests": 140,
            "max_pages": 30,
        }
    )

    vuln_app = create_dojo_app("vulnerable")
    vuln_scan = await SentinelPipeline(transport=httpx.ASGITransport(app=vuln_app)).run(deep_scope)

    rem_app = create_dojo_app("remediated")
    rem_scan = await SentinelPipeline(transport=httpx.ASGITransport(app=rem_app)).run(deep_scope)

    # All 7 non-DNS modules execute under in-memory transport (DNS skipped when transport is mocked)
    assert set(vuln_scan.deep_intel.modules_executed) == {
        "tls_crypto",
        "headers_csp",
        "cookies_cors",
        "tech_supply_chain",
        "sensitive_exposure",
        "api_surface",
        "content_secrets",
    }

    vuln_ids = {f.check_id for f in vuln_scan.findings}
    assert {"EXPOSURE-001", "EXPOSURE-004", "API-001", "API-002", "API-003", "TECH-001", "TECH-002", "TECH-003", "TECH-004"}.issubset(vuln_ids)
    assert ("AKIA" + "IOSFODNN7EXAMPLE") not in vuln_scan.model_dump_json()
    assert "/api/internal/admin-stats" in vuln_scan.deep_intel.js_endpoints
    assert any(u.endswith("/assets/app.js.map") for u in vuln_scan.deep_intel.source_maps_found)
    assert any(u.endswith("/openapi.json") for u in vuln_scan.deep_intel.api_docs_found)
    assert "TRACE" in vuln_scan.deep_intel.allowed_methods

    # Zero false positives on /clean control route
    clean_fps = [f for f in vuln_scan.findings if urlparse(f.asset).path == "/clean"]
    assert clean_fps == []

    # Score calibration preserved even under deep scan
    assert vuln_scan.summary.security_score < 45.0
    assert vuln_scan.summary.grade == "F"
    assert rem_scan.summary.security_score >= 82.0
    assert rem_scan.summary.grade in ("B+", "A", "A+")

    # Reports render Deep Intelligence cleanly
    html_out = export_html_report(vuln_scan)
    md_out = export_markdown_report(vuln_scan)
    assert "Deep Intelligence" in html_out
    assert "JS-Discovered Endpoints" in html_out
    assert "## Deep Intelligence" in md_out
    assert "Modules Executed" in md_out
