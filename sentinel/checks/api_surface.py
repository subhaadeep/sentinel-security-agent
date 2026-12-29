"""Strictly read-only API surface, HTTP methods, CORS reflection, OpenAPI, and GraphQL checks.

All network probes use safe OPTIONS or GET requests gated by ScopeGuard with strict byte caps.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from sentinel.checks.registry import get_compliance_mapping
from sentinel.config import get_settings
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.models import AssetRecord, Finding, FindingSource, Severity

_DANGEROUS_TRACE_METHODS = frozenset({"TRACE", "TRACK"})
_STATEFUL_METHODS = frozenset({"PUT", "DELETE"})
_CORS_PROBE_ORIGINS = ("https://sentinel-cors-check.invalid", "null")
_RATE_LIMIT_HEADERS = (
    "ratelimit-limit",
    "x-ratelimit-limit",
    "ratelimit-policy",
    "x-rate-limit-limit",
)
_DEBUG_HEADER_HINTS = (
    "x-debug-token",
    "x-debug-token-link",
    "x-symfony-profiler",
    "x-django-debug",
    "x-aspnet-debug",
    "x-clockwork-id",
    "x-flask-debug",
)
_STACK_TRACE_PATTERNS = (
    ("werkzeug_debugger", re.compile(r"(?i)werkzeug debugger|__debugger__\.js")),
    ("django_debug_page", re.compile(r"(?i)you're seeing this error because you have <code>debug = true</code>")),
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("sqlstate_error", re.compile(r"SQLSTATE\[[A-Z0-9]{5}\]")),
    ("dotnet_stack_trace", re.compile(r"System\.[A-Za-z]+Exception:\s")),
    ("php_fatal_uncaught", re.compile(r"Fatal error:\s+Uncaught\s+")),
)
_HTML_TAG_RE = re.compile(r"(?i)^\s*(?:<!doctype\s+html|<html|<head|<body|<script|<div)")


def _is_html_response(content_type: str, text: str) -> bool:
    ct = content_type.lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    return bool(_HTML_TAG_RE.match(text[:512].lstrip()))


def _origin_of(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _pick_api_probe_targets(origin_url: str, assets: list[AssetRecord]) -> list[str]:
    """Choose the root origin plus up to 2 discovered API endpoints (in-scope)."""
    origin = _origin_of(origin_url)
    origin_host = (urlparse(origin).hostname or "").lower()
    targets: list[str] = [f"{origin}/"]
    seen: set[str] = {targets[0]}

    for asset in assets:
        if asset.status_code is None or asset.status_code >= 500 or asset.error:
            continue
        parsed = urlparse(asset.final_url)
        if (parsed.hostname or "").lower() != origin_host:
            continue
        is_api = asset.page_type == "api_json" or parsed.path.lower().startswith("/api")
        if is_api and asset.final_url not in seen:
            seen.add(asset.final_url)
            targets.append(asset.final_url)
            if len(targets) >= 3:
                break
    return targets


async def _safe_request(
    client: httpx.AsyncClient,
    guard: ScopeGuard,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = 65_536,
) -> tuple[int, dict[str, str], bytes] | None:
    decision = guard.check_url(url, context=f"api_probe_{method.lower()}", record_block=False)
    if not decision.allowed:
        return None
    if not await guard.acquire_request_slot(decision.normalized_url):
        return None

    timeout = min(guard.config.timeout_seconds, 6.0)
    try:
        async with asyncio.timeout(timeout):
            async with client.stream(method, decision.normalized_url, headers=headers or {}) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes(chunk_size=16384):
                    remaining = max_bytes - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                return resp.status_code, resp_headers, b"".join(chunks)
    except (httpx.HTTPError, TimeoutError, OSError):
        return None


async def run_api_surface_checks(
    origin_url: str,
    assets: list[AssetRecord],
    guard: ScopeGuard,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Evaluate HTTP method hygiene, CORS reflection, OpenAPI/Swagger, GraphQL, debug leaks, and rate limits."""
    origin = _origin_of(origin_url)
    settings = get_settings()
    findings: list[Finding] = []
    allowed_methods_set: set[str] = set()
    api_docs_found: list[str] = []
    graphql_endpoints: list[str] = []
    rate_limit_seen = False

    for asset in assets:
        low_hdrs = {k.lower(): v for k, v in asset.headers.items()}
        if any(h in low_hdrs for h in _RATE_LIMIT_HEADERS):
            rate_limit_seen = True

    probe_targets = _pick_api_probe_targets(origin_url, assets)

    client_kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "timeout": httpx.Timeout(min(guard.config.timeout_seconds, 6.0)),
        "headers": {"User-Agent": settings.default_user_agent},
        "verify": not guard.config.allow_localhost,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. API-001: Safe OPTIONS method discovery
        for target in probe_targets:
            res = await _safe_request(client, guard, "OPTIONS", target, max_bytes=4096)
            if res is None:
                continue
            status, headers, _ = res
            if any(h in headers for h in _RATE_LIMIT_HEADERS):
                rate_limit_seen = True
            allow_raw = headers.get("allow", "")
            if not allow_raw:
                continue
            methods = sorted({m.strip().upper() for m in allow_raw.split(",") if m.strip()})
            allowed_methods_set.update(methods)
            trace_hits = [m for m in methods if m in _DANGEROUS_TRACE_METHODS]
            stateful_hits = [m for m in methods if m in _STATEFUL_METHODS]
            if trace_hits or stateful_hits:
                flagged = trace_hits + stateful_hits
                severity = Severity.MEDIUM if trace_hits else Severity.INFO
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=target,
                        check_id="API-001",
                        title=f"Potentially risky HTTP methods advertised ({', '.join(flagged)})",
                        category="api",
                        severity=severity,
                        confidence=0.90,
                        evidence={
                            "allow_header": allow_raw,
                            "allowed_methods": methods,
                            "flagged_methods": flagged,
                            "status_code": status,
                        },
                        raw_evidence={"url": target, "status_code": status, "allow": allow_raw},
                        impact="TRACE/TRACK methods can enable cross-site tracing (XST) or proxy header echo, and unintended PUT/DELETE exposure increases attack surface.",
                        recommendation="Disable TRACE/TRACK globally and restrict Allow methods to only those explicitly required by each endpoint.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("API-001"),
                    )
                )

        # 2. API-002: Passive CORS Origin Reflection & null Origin Probe
        for target in probe_targets:
            for probe_origin in _CORS_PROBE_ORIGINS:
                res = await _safe_request(
                    client,
                    guard,
                    "GET",
                    target,
                    headers={"Origin": probe_origin},
                    max_bytes=8192,
                )
                if res is None:
                    continue
                status, headers, _ = res
                if any(h in headers for h in _RATE_LIMIT_HEADERS):
                    rate_limit_seen = True
                acao = headers.get("access-control-allow-origin", "").strip()
                acac = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
                if acao == probe_origin:
                    severity = Severity.HIGH if acac else Severity.MEDIUM
                    label = "null origin" if probe_origin == "null" else "arbitrary Origin reflection"
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=target,
                            check_id="API-002",
                            title=f"Permissive CORS policy ({label})",
                            category="api",
                            severity=severity,
                            confidence=0.95,
                            evidence={
                                "probe_origin": probe_origin,
                                "access_control_allow_origin": acao,
                                "access_control_allow_credentials": acac,
                                "status_code": status,
                            },
                            raw_evidence={
                                "url": target,
                                "probe_origin": probe_origin,
                                "acao": acao,
                                "acac": acac,
                            },
                            impact="Reflecting untrusted Origins or trusting 'null' allows malicious web pages to read cross-origin API responses, especially when credentials are permitted.",
                            recommendation="Validate Origin against an explicit server-side allowlist and never reflect arbitrary origins or 'null' with Access-Control-Allow-Credentials: true.",
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("API-002"),
                        )
                    )
                    break  # One reflection finding per endpoint is enough

        # 3. API-003: OpenAPI / Swagger Specification Exposure
        for doc_path in ("/openapi.json", "/swagger.json", "/api-docs"):
            doc_url = f"{origin}{doc_path}"
            res = await _safe_request(client, guard, "GET", doc_url, max_bytes=131_072)
            if res is None:
                continue
            status, headers, raw = res
            if status != 200:
                continue
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            if _is_html_response(ct, text):
                continue
            try:
                spec = json.loads(text)
            except (ValueError, TypeError):
                continue
            if (
                isinstance(spec, dict)
                and ("openapi" in spec or "swagger" in spec)
                and isinstance(spec.get("paths"), dict)
            ):
                api_docs_found.append(doc_url)
                path_count = len(spec["paths"])
                spec_version = str(spec.get("openapi") or spec.get("swagger"))
                severity = Severity.MEDIUM if path_count >= 5 else Severity.LOW
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=doc_url,
                        check_id="API-003",
                        title=f"Public OpenAPI/Swagger specification exposed ({doc_path})",
                        category="api",
                        severity=severity,
                        confidence=0.96,
                        evidence={
                            "path": doc_path,
                            "spec_version": spec_version,
                            "paths_count": path_count,
                            "sample_paths": sorted(spec["paths"].keys())[:8],
                        },
                        raw_evidence={"url": doc_url, "status_code": status, "paths_count": path_count},
                        impact="Public API schema documents accelerate reconnaissance by enumerating routes, parameters, authentication schemes, and internal operations.",
                        recommendation="Restrict API documentation endpoints to authenticated developers or internal networks if the API is not intentionally public.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("API-003"),
                    )
                )

        # 4. API-004: Read-only GraphQL Endpoint Probe
        for gql_path in ("/graphql", "/api/graphql"):
            gql_probe_url = f"{origin}{gql_path}?query=%7B__typename%7D"
            res = await _safe_request(client, guard, "GET", gql_probe_url, max_bytes=32_768)
            if res is None:
                continue
            status, headers, raw = res
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            if status >= 500 or _is_html_response(ct, text):
                continue
            try:
                payload = json.loads(text)
            except (ValueError, TypeError):
                continue
            if not isinstance(payload, dict):
                continue
            has_data_typename = isinstance(payload.get("data"), dict) and "__typename" in payload["data"]
            has_gql_errors = (
                status != 404
                and isinstance(payload.get("errors"), list)
                and any(isinstance(err, dict) and "message" in err for err in payload["errors"])
            )
            if has_data_typename or has_gql_errors:
                canonical_gql = f"{origin}{gql_path}"
                graphql_endpoints.append(canonical_gql)
                severity = Severity.MEDIUM if has_data_typename else Severity.LOW
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=canonical_gql,
                        check_id="API-004",
                        title=f"GraphQL endpoint reachable via GET ({gql_path})",
                        category="api",
                        severity=severity,
                        confidence=0.94,
                        evidence={
                            "path": gql_path,
                            "status_code": status,
                            "typename_returned": has_data_typename,
                            "graphql_errors_shape": has_gql_errors,
                        },
                        raw_evidence={"url": gql_probe_url, "status_code": status, "content_type": ct},
                        impact="Accessible GraphQL endpoints should enforce authentication, disable introspection in production, and apply query depth/cost limits to prevent schema disclosure and abuse.",
                        recommendation="Disable GraphQL GET queries where unnecessary, disable production introspection, enforce authz per resolver, and add query complexity limits.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("API-004"),
                    )
                )

    # 5. API-005: Verbose debug/profiler headers & framework stack traces (passive on crawled assets)
    for asset in assets:
        if asset.status_code is None or asset.error:
            continue
        low_asset_headers = {k.lower(): v for k, v in asset.headers.items()}
        debug_hits = [h for h in _DEBUG_HEADER_HINTS if h in low_asset_headers]
        trace_hits: list[str] = []
        if asset.body_excerpt:
            for label, pat in _STACK_TRACE_PATTERNS:
                if pat.search(asset.body_excerpt):
                    trace_hits.append(label)
        if debug_hits or trace_hits:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="API-005",
                    title="Verbose debug header or framework stack trace exposed",
                    category="api",
                    severity=Severity.MEDIUM,
                    confidence=0.92,
                    evidence={
                        "debug_headers": debug_hits,
                        "stack_trace_signatures": trace_hits,
                        "status_code": asset.status_code,
                    },
                    raw_evidence={
                        "url": asset.final_url,
                        "debug_headers": debug_hits,
                        "stack_trace_signatures": trace_hits,
                    },
                    impact="Debug profilers and raw stack traces reveal internal file paths, framework versions, SQL queries, and application internals.",
                    recommendation="Disable debug mode and profiler middleware in production and return generic error responses while logging details server-side.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("API-005"),
                )
            )

    # 6. API-006: Rate-limit header posture (INFO) when API endpoints exist
    api_assets_exist = (
        any(a.page_type == "api_json" or urlparse(a.final_url).path.lower().startswith("/api") for a in assets)
        or bool(api_docs_found)
        or bool(graphql_endpoints)
    )
    if api_assets_exist and not rate_limit_seen:
        primary_api = next(
            (a.final_url for a in assets if a.page_type == "api_json" or urlparse(a.final_url).path.lower().startswith("/api")),
            api_docs_found[0] if api_docs_found else (graphql_endpoints[0] if graphql_endpoints else f"{origin}/"),
        )
        findings.append(
            Finding(
                finding_id="TMP",
                asset=primary_api,
                check_id="API-006",
                title="No standard API rate-limit headers observed",
                category="api",
                severity=Severity.INFO,
                confidence=0.72,
                evidence={
                    "checked_headers": list(_RATE_LIMIT_HEADERS),
                    "rate_limit_header_present": False,
                },
                raw_evidence={"url": primary_api, "rate_limit_header_present": False},
                impact="Without visible rate-limit signaling or throttling, API endpoints may be more susceptible to automated abuse or resource exhaustion (note: throttling may exist silently at the edge/WAF).",
                recommendation="Confirm server-side/WAF rate limiting is enforced on API routes and optionally return standard RateLimit-* headers to guide well-behaved clients.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("API-006"),
            )
        )

    intel = {
        "allowed_methods": sorted(allowed_methods_set),
        "api_docs_found": sorted(set(api_docs_found)),
        "graphql_endpoints": sorted(set(graphql_endpoints)),
    }
    return findings, intel
