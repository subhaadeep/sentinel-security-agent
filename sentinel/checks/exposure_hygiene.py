"""Strictly non-destructive sensitive exposure and repository hygiene checks.

Every probe:
- Is gated by ScopeGuard (domain allowlist, SSRF guard, excluded paths, rate/request budget).
- Uses read-only streaming GET requests with strict byte caps.
- Verifies concrete content signatures (and rejects HTML SPA 200 fallbacks) to prevent false positives.
- Redacts any secret-bearing values from `.env` evidence before storing findings.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from sentinel.checks.registry import get_compliance_mapping
from sentinel.config import get_settings
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.models import AssetRecord, Finding, FindingSource, Severity

_GIT_HEAD_RE = re.compile(r"^\s*ref:\s*refs/[A-Za-z0-9._/\-]+", re.MULTILINE)
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=\s*(.+?)\s*$")
_DIR_INDEX_RE = re.compile(r"(?i)<(?:title|h1)[^>]*>\s*index of\s+/", re.MULTILINE)
_HTML_TAG_RE = re.compile(r"(?i)^\s*(?:<!doctype\s+html|<html|<head|<body|<script|<div)")

_SENSITIVE_ENV_KEY_TOKENS = (
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "KEY",
    "DATABASE_URL",
    "DB_PASS",
    "CREDENTIALS",
    "PRIVATE",
    "AUTH",
    "DSN",
    "WEBHOOK",
    "SALT",
)


def _is_html_response(content_type: str, text: str) -> bool:
    """Return True when a response looks like an HTML document (e.g., SPA fallback 200)."""
    ct = content_type.lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    head = text[:512].lstrip()
    return bool(_HTML_TAG_RE.match(head))


def _origin_of(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _redact_env_keys(text: str) -> tuple[list[str], list[str]]:
    """Extract env variable names and redacted key=value previews (never raw secret values)."""
    keys: list[str] = []
    previews: list[str] = []
    for raw_line in text.splitlines()[:120]:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(line)
        if not match:
            continue
        key, val = match.group(1), match.group(2)
        if key not in keys:
            keys.append(key)
        is_sensitive = any(tok in key for tok in _SENSITIVE_ENV_KEY_TOKENS) or len(val) >= 12
        redacted_val = "<redacted>" if is_sensitive else f"<redacted:{len(val)}chars>"
        if len(previews) < 12:
            previews.append(f"{key}={redacted_val}")
    return keys, previews


async def _safe_get_bytes(
    client: httpx.AsyncClient,
    guard: ScopeGuard,
    url: str,
    *,
    max_bytes: int = 65_536,
    context: str = "exposure_probe",
) -> tuple[int, dict[str, str], bytes, bool] | None:
    """Issue a ScopeGuard-checked, byte-capped read-only GET request."""
    decision = guard.check_url(url, context=context, record_block=False)
    if not decision.allowed:
        return None
    if not await guard.acquire_request_slot(decision.normalized_url):
        return None

    timeout = min(guard.config.timeout_seconds, 6.0)
    try:
        async with asyncio.timeout(timeout):
            async with client.stream("GET", decision.normalized_url) as resp:
                # Never follow redirects into arbitrary HTML login pages or external hosts
                headers = {k.lower(): v for k, v in resp.headers.items()}
                chunks: list[bytes] = []
                total = 0
                truncated = False
                async for chunk in resp.aiter_bytes(chunk_size=16384):
                    remaining = max_bytes - total
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                return resp.status_code, headers, b"".join(chunks), truncated
    except (httpx.HTTPError, TimeoutError, OSError):
        return None


def _discover_first_party_source_maps(
    origin: str,
    assets: list[AssetRecord],
    discovered_source_maps: list[str] | None,
) -> list[str]:
    """Build a bounded, deduped list of candidate first-party JS source map URLs."""
    origin_host = (urlparse(origin).hostname or "").lower()
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(raw_url: str) -> None:
        resolved = urljoin(f"{origin}/", raw_url.strip())
        parsed = urlparse(resolved)
        if parsed.scheme not in ("http", "https"):
            return
        if (parsed.hostname or "").lower() != origin_host:
            return
        if resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)

    for sm_url in discovered_source_maps or []:
        _add(sm_url)

    for asset in assets:
        if asset.page_type == "script":
            path = urlparse(asset.final_url).path
            if path.endswith(".js"):
                _add(f"{asset.final_url}.map")

    return candidates[:6]


def _verify_diagnostic_signature(path: str, content_type: str, text: str) -> str | None:
    """Return a concise evidence signature string if response truly matches the diagnostic endpoint."""
    if path == "/actuator/env":
        if "html" in content_type.lower():
            return None
        try:
            payload = json.loads(text)
            if isinstance(payload, dict) and (
                "propertySources" in payload or "activeProfiles" in payload
            ):
                return "spring_actuator_env_json"
        except (ValueError, TypeError):
            return None
        return None

    if path == "/actuator/health":
        if "html" in content_type.lower():
            return None
        try:
            payload = json.loads(text)
            if (
                isinstance(payload, dict)
                and payload.get("status") in {"UP", "DOWN", "OUT_OF_SERVICE", "UNKNOWN"}
                and len(payload) <= 10
            ):
                # Minimal public liveness probe ({"status": "UP"}) discloses no sensitive internals
                if set(payload.keys()) <= {"status", "groups"}:
                    return None
                return f"spring_actuator_health_details:{payload.get('status')}"
        except (ValueError, TypeError):
            return None
        return None

    if path == "/phpinfo.php":
        if "PHP Version" in text and ("php.ini" in text or "Configure Command" in text):
            return "phpinfo_output"
        return None

    if path == "/server-status":
        if "Apache Server Status" in text or (
            "Total accesses:" in text and "Server uptime:" in text
        ):
            return "apache_server_status"
        return None

    if path == "/debug/vars":
        if "html" in content_type.lower():
            return None
        try:
            payload = json.loads(text)
            if isinstance(payload, dict) and "cmdline" in payload and "memstats" in payload:
                return "go_expvar_debug_vars"
        except (ValueError, TypeError):
            return None
        return None

    return None


async def run_exposure_hygiene_checks(
    origin_url: str,
    guard: ScopeGuard,
    *,
    assets: list[AssetRecord] | None = None,
    discovered_source_maps: list[str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run strictly non-destructive, content-signature-verified sensitive exposure checks."""
    origin = _origin_of(origin_url)
    settings = get_settings()
    findings: list[Finding] = []
    source_maps_found: list[str] = []
    probes_sent = 0
    git_checked = False
    env_checked = False

    client_kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "timeout": httpx.Timeout(min(guard.config.timeout_seconds, 6.0)),
        "headers": {"User-Agent": settings.default_user_agent},
        "verify": not guard.config.allow_localhost,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. EXPOSURE-001: /.git/HEAD
        git_url = f"{origin}/.git/HEAD"
        res = await _safe_get_bytes(client, guard, git_url, max_bytes=4096)
        if res is not None:
            probes_sent += 1
            git_checked = True
            status, headers, raw, _ = res
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            if status == 200 and not _is_html_response(ct, text):
                match = _GIT_HEAD_RE.search(text)
                if match:
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=git_url,
                            check_id="EXPOSURE-001",
                            title="Exposed Git repository metadata (/.git/HEAD)",
                            category="exposure",
                            severity=Severity.CRITICAL,
                            confidence=0.99,
                            evidence={
                                "path": "/.git/HEAD",
                                "status_code": status,
                                "content_type": ct,
                                "signature": match.group(0).strip()[:80],
                            },
                            raw_evidence={
                                "url": git_url,
                                "status_code": status,
                                "content_type": ct,
                                "matched_ref": match.group(0).strip()[:80],
                            },
                            impact="An exposed .git directory can allow attackers to reconstruct source code, commit history, and embedded credentials.",
                            recommendation="Block HTTP access to dotfiles (including /.git/) at the web server or CDN layer immediately and rotate any secrets that were ever committed.",
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("EXPOSURE-001"),
                        )
                    )

        # 2. EXPOSURE-002: /.env (strictly redacted!)
        env_url = f"{origin}/.env"
        res = await _safe_get_bytes(client, guard, env_url, max_bytes=16_384)
        if res is not None:
            probes_sent += 1
            env_checked = True
            status, headers, raw, _ = res
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            if (
                status == 200
                and not _is_html_response(ct, text)
                and "javascript" not in ct.lower()
                and "css" not in ct.lower()
                and "xml" not in ct.lower()
            ):
                env_keys, env_previews = _redact_env_keys(text)
                has_sensitive_env_key = any(
                    any(tok in k for tok in _SENSITIVE_ENV_KEY_TOKENS) for k in env_keys
                )
                if len(env_keys) >= 2 or has_sensitive_env_key:
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=env_url,
                            check_id="EXPOSURE-002",
                            title="Exposed environment configuration file (/.env)",
                            category="exposure",
                            severity=Severity.CRITICAL,
                            confidence=0.98,
                            evidence={
                                "path": "/.env",
                                "status_code": status,
                                "content_type": ct,
                                "keys_detected": env_keys[:20],
                                "redacted_preview": env_previews,
                                "secrets_redacted": True,
                            },
                            raw_evidence={
                                "url": env_url,
                                "status_code": status,
                                "keys_count": len(env_keys),
                                "keys_detected": env_keys[:20],
                            },
                            impact="Environment files commonly contain database credentials, API keys, signing secrets, and cloud tokens that enable full service compromise.",
                            recommendation="Remove .env files from public web roots, deny dotfile requests at the reverse proxy/CDN, and rotate every exposed credential.",
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("EXPOSURE-002"),
                        )
                    )

        # 3. EXPOSURE-003: Diagnostic & Actuator Endpoints
        diag_paths = ("/actuator/env", "/actuator/health", "/phpinfo.php", "/server-status", "/debug/vars")
        for path in diag_paths:
            diag_url = f"{origin}{path}"
            res = await _safe_get_bytes(client, guard, diag_url, max_bytes=32_768)
            if res is None:
                continue
            probes_sent += 1
            status, headers, raw, _ = res
            if status != 200:
                continue
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            sig = _verify_diagnostic_signature(path, ct, text)
            if sig:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=diag_url,
                        check_id="EXPOSURE-003",
                        title=f"Exposed diagnostic endpoint ({path})",
                        category="exposure",
                        severity=Severity.HIGH,
                        confidence=0.96,
                        evidence={
                            "path": path,
                            "status_code": status,
                            "content_type": ct,
                            "signature": sig,
                        },
                        raw_evidence={
                            "url": diag_url,
                            "status_code": status,
                            "content_type": ct,
                            "signature": sig,
                        },
                        impact="Diagnostic and profiler endpoints disclose runtime configuration, environment internals, dependency versions, and operational metadata useful for targeted attacks.",
                        recommendation=f"Restrict {path} to internal management networks or disable it entirely in production deployments.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("EXPOSURE-003"),
                    )
                )

        # 4. EXPOSURE-004: Reachable JS Source Maps
        sm_candidates = _discover_first_party_source_maps(origin, assets or [], discovered_source_maps)
        for sm_url in sm_candidates:
            res = await _safe_get_bytes(client, guard, sm_url, max_bytes=131_072)
            if res is None:
                continue
            probes_sent += 1
            status, headers, raw, _ = res
            if status != 200:
                continue
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            if _is_html_response(ct, text):
                continue
            try:
                parsed_map = json.loads(text)
            except (ValueError, TypeError):
                # Truncated large valid source maps can still start with {"version":3,"sources":[... and contain "mappings"
                if '"sources"' in text and '"mappings"' in text and '"version"' in text[:80]:
                    parsed_map = {"sources": [], "mappings": "<truncated>", "_truncated_match": True}
                else:
                    continue
            if (
                isinstance(parsed_map, dict)
                and isinstance(parsed_map.get("sources"), list)
                and isinstance(parsed_map.get("mappings"), str)
            ):
                source_maps_found.append(sm_url)
                sample_sources = [str(s)[:100] for s in parsed_map.get("sources", [])[:6]]
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=sm_url,
                        check_id="EXPOSURE-004",
                        title=f"Publicly reachable JavaScript source map ({urlparse(sm_url).path})",
                        category="exposure",
                        severity=Severity.MEDIUM,
                        confidence=0.95,
                        evidence={
                            "source_map_url": sm_url,
                            "status_code": status,
                            "sources_count": len(parsed_map.get("sources", [])),
                            "sample_sources": sample_sources,
                        },
                        raw_evidence={
                            "url": sm_url,
                            "status_code": status,
                            "content_type": ct,
                            "sources_count": len(parsed_map.get("sources", [])),
                        },
                        impact="Published source maps expose unminified client-side source code, internal route names, developer comments, and business logic.",
                        recommendation="Upload source maps privately to your error-tracking service and exclude *.map files from public CDN/static deployments.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("EXPOSURE-004"),
                    )
                )

        # 5. EXPOSURE-005: /.DS_Store magic bytes & open directory listing
        ds_url = f"{origin}/.DS_Store"
        res = await _safe_get_bytes(client, guard, ds_url, max_bytes=4096)
        if res is not None:
            probes_sent += 1
            status, headers, raw, _ = res
            ct = headers.get("content-type", "")
            if (
                status == 200
                and "text/html" not in ct.lower()
                and (raw.startswith(b"\x00\x00\x00\x01Bud1") or b"Bud1" in raw[:8])
            ):
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=ds_url,
                        check_id="EXPOSURE-005",
                        title="Exposed macOS metadata file (/.DS_Store)",
                        category="exposure",
                        severity=Severity.LOW,
                        confidence=0.97,
                        evidence={
                            "path": "/.DS_Store",
                            "status_code": status,
                            "magic_signature": "Bud1",
                        },
                        raw_evidence={"url": ds_url, "status_code": status, "content_type": ct},
                        impact="Exposed .DS_Store files leak directory structures and filenames of sibling assets in the web root.",
                        recommendation="Remove .DS_Store files from deployment artifacts and block dotfile access at the web server.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("EXPOSURE-005"),
                    )
                )

        # 6. EXPOSURE-006: OIDC / JWKS metadata discovery (INFO)
        for wk_path, kind in (
            ("/.well-known/openid-configuration", "openid_configuration"),
            ("/.well-known/jwks.json", "jwks"),
        ):
            wk_url = f"{origin}{wk_path}"
            res = await _safe_get_bytes(client, guard, wk_url, max_bytes=32_768)
            if res is None:
                continue
            probes_sent += 1
            status, headers, raw, _ = res
            if status != 200:
                continue
            ct = headers.get("content-type", "")
            text = raw.decode("utf-8", errors="replace")
            if _is_html_response(ct, text):
                continue
            try:
                data = json.loads(text)
            except (ValueError, TypeError):
                continue
            if not isinstance(data, dict):
                continue

            if kind == "openid_configuration" and "issuer" in data and (
                "authorization_endpoint" in data or "jwks_uri" in data
            ):
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=wk_url,
                        check_id="EXPOSURE-006",
                        title="OpenID Connect discovery metadata exposed",
                        category="exposure",
                        severity=Severity.INFO,
                        confidence=0.95,
                        evidence={
                            "path": wk_path,
                            "metadata_type": kind,
                            "issuer": str(data.get("issuer", ""))[:120],
                            "has_jwks_uri": bool(data.get("jwks_uri")),
                        },
                        raw_evidence={"url": wk_url, "status_code": status, "keys": sorted(data.keys())[:20]},
                        impact="Standard OIDC discovery documents are intentionally public for federated auth, but confirm no internal-only endpoints or staging issuers are advertised.",
                        recommendation="Verify the advertised issuer, authorization, token, and JWKS endpoints match production policy and enforce strict redirect_uri allowlists.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("EXPOSURE-006"),
                    )
                )
            elif kind == "jwks" and isinstance(data.get("keys"), list):
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=wk_url,
                        check_id="EXPOSURE-006",
                        title="JWKS public key set metadata discovered",
                        category="exposure",
                        severity=Severity.INFO,
                        confidence=0.95,
                        evidence={
                            "path": wk_path,
                            "metadata_type": kind,
                            "keys_count": len(data["keys"]),
                        },
                        raw_evidence={"url": wk_url, "status_code": status, "keys_count": len(data["keys"])},
                        impact="Public JWKS endpoints support JWT verification; confirm only public key components (no private 'd'/'p'/'q' fields) are published.",
                        recommendation="Ensure JWKS rotation removes retired keys cleanly and never exposes private key parameters.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("EXPOSURE-006"),
                    )
                )

    # Check crawled HTML assets for open directory listings (EXPOSURE-005)
    for asset in assets or []:
        if asset.page_type != "html" or asset.status_code != 200 or not asset.body_excerpt:
            continue
        if _DIR_INDEX_RE.search(asset.body_excerpt[:2048]) and "<a href=" in asset.body_excerpt.lower():
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="EXPOSURE-005",
                    title="Open directory listing enabled",
                    category="exposure",
                    severity=Severity.LOW,
                    confidence=0.92,
                    evidence={
                        "url": asset.final_url,
                        "signature": "Index of /",
                    },
                    raw_evidence={"url": asset.final_url, "status_code": asset.status_code},
                    impact="Directory indexing allows visitors to enumerate files, backups, and unlinked assets inside the folder.",
                    recommendation="Disable directory indexing (e.g., Apache 'Options -Indexes' or nginx 'autoindex off;').",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("EXPOSURE-005"),
                )
            )

    intel = {
        "source_maps_found": source_maps_found,
        "probes_sent": probes_sent,
        "checked_git_env": git_checked and env_checked,
    }
    return findings, intel
