"""Technology fingerprinting, outdated version checks, and bounded JS bundle intelligence."""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from sentinel.checks.registry import get_compliance_mapping
from sentinel.config import get_settings
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.models import AssetRecord, Finding, FindingSource, Severity, TechFingerprint

_SOURCE_MAP_RE = re.compile(r"(?m)//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")

_JS_SECRET_PATTERNS: list[tuple[str, Severity, re.Pattern[str]]] = [
    ("aws_access_key_id", Severity.HIGH, re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("google_api_key", Severity.HIGH, re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("stripe_live_secret_key", Severity.CRITICAL, re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b")),
    ("github_personal_access_token", Severity.CRITICAL, re.compile(r"\b(ghp_[0-9A-Za-z]{20,})\b")),
    ("slack_bot_token", Severity.CRITICAL, re.compile(r"\b(xoxb-[0-9A-Za-z\-]{20,})\b")),
    ("private_key_block", Severity.CRITICAL, re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
]

_JS_ROUTE_RE = re.compile(
    r"""['"]((?:/(?:api|graphql|internal|admin|v[0-9]+)(?:/[A-Za-z0-9._\-:{}]*){0,6}))['"]"""
)

_DOM_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("eval", re.compile(r"(?<![.\w$])eval\s*\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("postMessage_wildcard", re.compile(r"\.postMessage\s*\([^;\n]{0,120},\s*['\"]\*['\"]\s*\)")),
]

_JS_LIB_VERSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jQuery", re.compile(r"(?i)jquery[-.](\d+\.\d+(?:\.\d+)?)")),
    ("Bootstrap", re.compile(r"(?i)bootstrap[-.](\d+\.\d+(?:\.\d+)?)")),
    ("AngularJS", re.compile(r"(?i)angular(?:js)?[-.](\d+\.\d+(?:\.\d+)?)")),
    ("Lodash", re.compile(r"(?i)lodash[-.](\d+\.\d+(?:\.\d+)?)")),
    ("React", re.compile(r"(?i)react(?:-dom)?[-.](\d+\.\d+(?:\.\d+)?)")),
    ("Vue", re.compile(r"(?i)vue[-.](\d+\.\d+(?:\.\d+)?)")),
]


def _redact_secret(value: str) -> str:
    """Strictly redact matched secret tokens so full secrets never enter reports or DBs."""
    if "BEGIN" in value and "PRIVATE KEY" in value:
        return "-----BEGIN <redacted> PRIVATE KEY-----"
    if len(value) <= 8:
        return "<redacted>"
    return f"{value[:4]}****{value[-2:]}"


def _parse_ver(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    nums = re.findall(r"\d+", version)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])


def _is_outdated_tech(name: str, version: str | None) -> tuple[Severity, str] | None:
    """Flag outdated/EOL versions without false-positiving patch-missing major.minor strings."""
    ver = _parse_ver(version)
    if ver is None:
        return None
    low = name.lower()

    if low == "apache":
        # Patch-level CVE threshold (2.4.51) requires patch version to avoid FP on "Apache/2.4"
        if ver[:2] < (2, 4) or (len(ver) >= 3 and ver < (2, 4, 51)):
            return (Severity.MEDIUM, f"Apache {version} is outdated (< 2.4.51; known path traversal CVEs in 2.4.49/2.4.50).")
    elif low == "nginx":
        if len(ver) >= 2 and ver < (1, 24):
            return (Severity.LOW, f"nginx {version} is an older/EOL branch (< 1.24).")
    elif low == "php":
        if len(ver) >= 2 and ver < (8, 1):
            return (Severity.MEDIUM, f"PHP {version} is end-of-life (< 8.1).")
    elif low == "express":
        if len(ver) >= 2 and ver < (4, 18):
            return (Severity.LOW, f"Express {version} is outdated (< 4.18).")
    elif low == "jquery":
        if ver < (3, 0):
            return (Severity.MEDIUM, f"jQuery {version} is end-of-life (1.x/2.x contain known XSS CVEs).")
        if len(ver) >= 2 and ver < (3, 5):
            return (Severity.LOW, f"jQuery {version} is outdated (< 3.5.0).")
    elif low == "bootstrap":
        if ver < (4, 0):
            return (Severity.LOW, f"Bootstrap {version} (3.x) is end-of-life.")
        if len(ver) >= 2 and ver < (4, 6):
            return (Severity.LOW, f"Bootstrap {version} is outdated (< 4.6.0).")
    elif low == "angularjs":
        if ver < (2, 0):
            return (Severity.MEDIUM, f"AngularJS {version} (1.x) is end-of-life since Dec 2021.")
    elif low == "lodash":
        # Patch-level CVE threshold (4.17.15) requires patch version to avoid FP on "Lodash/4.17"
        if ver[:2] < (4, 17) or (len(ver) >= 3 and ver <= (4, 17, 15)):
            return (Severity.MEDIUM, f"Lodash {version} is vulnerable to prototype pollution (<= 4.17.15).")
    return None


def fingerprint_assets(assets: list[AssetRecord]) -> tuple[list[TechFingerprint], list[str]]:
    """Fingerprint CDN/WAF, web servers, backend frameworks, and JS libraries from passive evidence."""
    found: dict[tuple[str, str], TechFingerprint] = {}
    waf_cdn: set[str] = set()

    def _add(name: str, category: str, version: str | None = None, confidence: float = 0.9, evidence: str = "") -> None:
        key = (name.lower(), category)
        existing = found.get(key)
        if existing is None or (version and not existing.version) or confidence > existing.confidence:
            found[key] = TechFingerprint(
                name=name,
                category=category,
                version=version,
                confidence=confidence,
                evidence=evidence[:140],
            )
        if category in ("waf", "cdn"):
            waf_cdn.add(name)

    for asset in assets:
        hdrs = {k.lower(): v for k, v in asset.headers.items()}
        cookies_blob = " ; ".join(asset.set_cookies).lower()
        server = hdrs.get("server", "")
        powered = hdrs.get("x-powered-by", "")
        via = hdrs.get("via", "")
        body = asset.body_excerpt or ""
        body_low = body.lower()

        # CDN / WAF
        if "cf-ray" in hdrs or "cloudflare" in server.lower() or "__cf_bm" in cookies_blob:
            _add("Cloudflare", "cdn", evidence="cf-ray/server header")
        if "x-amz-cf-id" in hdrs or "x-amz-cf-pop" in hdrs or "cloudfront" in via.lower():
            _add("CloudFront", "cdn", evidence="x-amz-cf-id/via header")
        if "x-akamai-transformed" in hdrs or "akamai" in server.lower() or "akamaighost" in server.lower():
            _add("Akamai", "cdn", evidence="akamai header")
        if "fastly" in via.lower() or hdrs.get("x-served-by", "").lower().startswith("cache-"):
            _add("Fastly", "cdn", evidence="x-served-by/via header")
        if "x-vercel-id" in hdrs or "vercel" in server.lower():
            _add("Vercel", "cdn", evidence="x-vercel-id/server header")
        if "x-nf-request-id" in hdrs or "netlify" in server.lower():
            _add("Netlify", "cdn", evidence="x-nf-request-id/server header")
        if "x-amzn-waf-action" in hdrs or "awswaf" in cookies_blob:
            _add("AWS WAF", "waf", evidence="x-amzn-waf-action header")

        # Web servers
        for srv_name, pat in (
            ("nginx", re.compile(r"(?i)\bnginx(?:/([\d.]+))?")),
            ("Apache", re.compile(r"(?i)\bapache(?:/([\d.]+))?")),
            ("IIS", re.compile(r"(?i)\bmicrosoft-iis(?:/([\d.]+))?")),
            ("Envoy", re.compile(r"(?i)\benvoy(?:/([\d.]+))?")),
            ("uvicorn", re.compile(r"(?i)\buvicorn(?:/([\d.]+))?")),
        ):
            m = pat.search(server)
            if m:
                _add(srv_name, "server", version=m.group(1), evidence=f"Server: {server}")

        # Backend frameworks
        m_exp = re.search(r"(?i)\bexpress(?:/([\d.]+))?", powered)
        if m_exp:
            _add("Express", "framework", version=m_exp.group(1), evidence=f"X-Powered-By: {powered}")
        m_php = re.search(r"(?i)\bphp(?:/([\d.]+))?", powered)
        if m_php or "phpsessid" in cookies_blob:
            _add("PHP", "framework", version=m_php.group(1) if m_php else None, evidence=f"X-Powered-By: {powered}" if m_php else "PHPSESSID cookie")
        if "x-aspnet-version" in hdrs or "x-aspnetmvc-version" in hdrs or "__viewstate" in body_low:
            ver = hdrs.get("x-aspnet-version") or hdrs.get("x-aspnetmvc-version")
            _add("ASP.NET", "framework", version=ver, evidence="ASP.NET header/viewstate")
        if "x-nextjs-cache" in hdrs or "__next_data__" in body_low:
            _add("Next.js", "framework", evidence="x-nextjs-cache/__NEXT_DATA__")
        if "csrftoken" in cookies_blob and "django" in powered.lower():
            _add("Django", "framework", evidence="Django header/cookie")
        elif "x-django" in hdrs:
            _add("Django", "framework", evidence="x-django header")
        if "werkzeug" in server.lower() or "flask" in powered.lower():
            _add("Flask", "framework", evidence=f"Server/X-Powered-By: {server or powered}")
        if "x-runtime" in hdrs and "_rails" in cookies_blob:
            _add("Rails", "framework", evidence="x-runtime/_rails cookie")
        if "wp-content/" in body_low or "wp-includes/" in body_low:
            _add("WordPress", "cms", evidence="wp-content marker")
        if "x-shopid" in hdrs or "cdn.shopify.com" in body_low:
            _add("Shopify", "platform", evidence="x-shopid/cdn.shopify.com")

        # HTML meta generator & script URL library fingerprinting
        if asset.page_type == "html" and body:
            soup = BeautifulSoup(body, "html.parser")
            meta_gen = soup.find("meta", attrs={"name": re.compile(r"(?i)^generator$")})
            if meta_gen and meta_gen.get("content"):
                gen_val = str(meta_gen.get("content")).strip()
                m_wp = re.search(r"(?i)wordpress\s*([\d.]+)?", gen_val)
                if m_wp:
                    _add("WordPress", "cms", version=m_wp.group(1), evidence=f"meta generator: {gen_val}")

            for script in soup.find_all("script", src=True):
                src = str(script.get("src") or "")
                for lib_name, lib_pat in _JS_LIB_VERSION_PATTERNS:
                    m_lib = lib_pat.search(src)
                    if m_lib:
                        _add(lib_name, "js_library", version=m_lib.group(1), confidence=0.88, evidence=src[:100])

            if "data-reactroot" in body_low or "__react_devtools" in body_low:
                _add("React", "js_library", confidence=0.82, evidence="DOM React marker")
            if "ng-version=" in body_low:
                _add("Angular", "js_library", confidence=0.86, evidence="ng-version attribute")
            if "data-v-" in body_low:
                _add("Vue", "js_library", confidence=0.80, evidence="Vue scoped attribute")

    return sorted(found.values(), key=lambda t: (t.category, t.name.lower())), sorted(waf_cdn)


def _collect_first_party_js_urls(origin_url: str, assets: list[AssetRecord]) -> list[str]:
    """Collect up to 6 unique in-scope first-party JS script URLs."""
    origin_host = (urlparse(origin_url).hostname or "").lower()
    urls: list[str] = []
    seen: set[str] = set()

    def _add(raw_url: str, base_url: str) -> None:
        resolved = urljoin(base_url, raw_url.strip())
        parsed = urlparse(resolved)
        if parsed.scheme not in ("http", "https"):
            return
        if (parsed.hostname or "").lower() != origin_host:
            return
        if not parsed.path.lower().endswith(".js"):
            return
        if resolved not in seen:
            seen.add(resolved)
            urls.append(resolved)

    for asset in assets:
        if asset.page_type == "script":
            _add(asset.final_url, asset.final_url)
        elif asset.page_type == "html" and asset.body_excerpt:
            soup = BeautifulSoup(asset.body_excerpt, "html.parser")
            for script in soup.find_all("script", src=True):
                src = (script.get("src") or "").strip()
                if src:
                    _add(src, asset.final_url)

    return urls[:6]


def _scan_js_bundle_content(
    bundle_url: str,
    js_text: str,
    *,
    tech_stack: list[TechFingerprint],
) -> tuple[list[Finding], list[str], list[str], int]:
    """Analyze one JS bundle for secrets, API routes, risky DOM sinks, and sourceMappingURL comments."""
    findings: list[Finding] = []
    routes: list[str] = []
    source_maps: list[str] = []
    secrets_count = 0

    # Source map comments
    for match in _SOURCE_MAP_RE.finditer(js_text):
        raw_map = match.group(1).strip()
        if raw_map.startswith("data:"):
            continue
        source_maps.append(urljoin(bundle_url, raw_map))

    # Inline library banner version detection
    header_slice = js_text[:4096]
    for lib_name, pat in (
        ("jQuery", re.compile(r"(?i)jquery\s+v?(\d+\.\d+(?:\.\d+)?)")),
        ("Lodash", re.compile(r"(?i)lodash\s+v?(\d+\.\d+(?:\.\d+)?)")),
        ("Bootstrap", re.compile(r"(?i)bootstrap\s+v?(\d+\.\d+(?:\.\d+)?)")),
        ("AngularJS", re.compile(r"(?i)angularjs\s+v?(\d+\.\d+(?:\.\d+)?)")),
    ):
        m = pat.search(header_slice)
        if m and not any(t.name == lib_name and t.version for t in tech_stack):
            tech_stack.append(
                TechFingerprint(
                    name=lib_name,
                    category="js_library",
                    version=m.group(1),
                    confidence=0.88,
                    evidence=f"JS banner in {urlparse(bundle_url).path}",
                )
            )

    # TECH-002: Hardcoded secrets (STRICTLY REDACTED!)
    matched_secret_kinds: set[str] = set()
    for pattern_name, severity, pat in _JS_SECRET_PATTERNS:
        m = pat.search(js_text)
        if not m or pattern_name in matched_secret_kinds:
            continue
        matched_secret_kinds.add(pattern_name)
        secrets_count += 1
        redacted = _redact_secret(m.group(1))
        findings.append(
            Finding(
                finding_id="TMP",
                asset=bundle_url,
                check_id="TECH-002",
                title=f"Hardcoded secret pattern in JavaScript bundle ({pattern_name})",
                category="tech",
                severity=severity,
                confidence=0.92,
                evidence={
                    "pattern": pattern_name,
                    "redacted_match": redacted,
                    "secrets_redacted": True,
                    "bundle_path": urlparse(bundle_url).path,
                },
                raw_evidence={
                    "url": bundle_url,
                    "pattern": pattern_name,
                    "redacted_match": redacted,
                },
                impact="Client-side JavaScript is downloaded by every visitor; embedded API keys, tokens, or private keys can be extracted and abused directly.",
                recommendation="Revoke and rotate the exposed credential immediately, move privileged calls behind a server-side proxy, and add secret scanning to CI/CD.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TECH-002"),
            )
        )

    # TECH-003: Extract API / internal routes
    seen_routes: set[str] = set()
    for m in _JS_ROUTE_RE.finditer(js_text):
        route = m.group(1)
        if route not in seen_routes and len(route) > 3:
            seen_routes.add(route)
            routes.append(route)
            if len(routes) >= 25:
                break

    if routes:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=bundle_url,
                check_id="TECH-003",
                title=f"API/internal route strings discovered in JS bundle ({len(routes)})",
                category="tech",
                severity=Severity.INFO,
                confidence=0.82,
                evidence={
                    "bundle_path": urlparse(bundle_url).path,
                    "routes_count": len(routes),
                    "routes_sample": routes[:12],
                },
                raw_evidence={"url": bundle_url, "routes": routes[:20]},
                impact="Bundled route strings reveal backend API surface area (including potentially undocumented or internal routes) to passive observers.",
                recommendation="Ensure every discovered API and internal endpoint enforces server-side authentication and authorization; never rely on route obscurity.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TECH-003"),
            )
        )

    # TECH-004: Risky client-side DOM sink heuristics (manual_verification flagged; reduce framework boilerplate noise)
    bundle_name = urlparse(bundle_url).path.rsplit("/", 1)[-1].lower()
    is_framework_vendor_bundle = any(
        marker in bundle_name for marker in ("react-dom", "webpack-runtime", "webpack.", "polyfills")
    )
    is_react_internals = (
        "__SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED" in js_text
        or "react.element" in js_text
    )
    sinks_hit: list[str] = []
    if not is_framework_vendor_bundle:
        for sink_name, pat in _DOM_SINK_PATTERNS:
            if sink_name == "dangerouslySetInnerHTML" and is_react_internals:
                continue
            if pat.search(js_text):
                sinks_hit.append(sink_name)
    if sinks_hit:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=bundle_url,
                check_id="TECH-004",
                title=f"Risky client-side DOM sink pattern(s) in JS ({', '.join(sinks_hit)})",
                category="tech",
                severity=Severity.LOW,
                confidence=0.68,
                evidence={
                    "bundle_path": urlparse(bundle_url).path,
                    "sinks_detected": sinks_hit,
                    "manual_verification": True,
                },
                raw_evidence={"url": bundle_url, "sinks_detected": sinks_hit, "manual_verification": True},
                impact="Sinks such as eval(), document.write(), dangerouslySetInnerHTML, or wildcard postMessage can introduce DOM XSS or cross-origin message injection if fed untrusted input.",
                recommendation="Manually review each sink to verify inputs are strictly sanitized/escaped or replaced with safe DOM APIs (e.g., textContent) and explicit targetOrigin values.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TECH-004"),
            )
        )

    return findings, routes, source_maps, secrets_count


async def run_tech_js_intel_checks(
    origin_url: str,
    assets: list[AssetRecord],
    guard: ScopeGuard,
    *,
    fetch_bundles: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Fingerprint tech stack/WAF/CDN, flag outdated versions, and inspect first-party JS bundles."""
    tech_stack, waf_cdn = fingerprint_assets(assets)
    findings: list[Finding] = []
    js_endpoints: list[str] = []
    source_maps_discovered: list[str] = []
    bundles_inspected = 0
    secrets_found = 0

    if fetch_bundles:
        settings = get_settings()
        js_urls = _collect_first_party_js_urls(origin_url, assets)
        # Map already-fetched script assets to avoid duplicate HTTP requests
        cached_scripts = {
            a.final_url: a.body_excerpt
            for a in assets
            if a.page_type == "script" and a.status_code == 200 and a.body_excerpt
        }

        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": httpx.Timeout(min(guard.config.timeout_seconds, 6.0)),
            "headers": {"User-Agent": settings.default_user_agent},
            "verify": not guard.config.allow_localhost,
        }
        if transport is not None:
            client_kwargs["transport"] = transport

        async with httpx.AsyncClient(**client_kwargs) as client:
            for js_url in js_urls:
                js_text: str | None = cached_scripts.get(js_url)
                if js_text is None:
                    decision = guard.check_url(js_url, context="js_bundle_fetch", record_block=False)
                    if not decision.allowed:
                        continue
                    if not await guard.acquire_request_slot(decision.normalized_url):
                        continue
                    try:
                        async with asyncio.timeout(min(guard.config.timeout_seconds, 6.0)):
                            async with client.stream("GET", decision.normalized_url) as resp:
                                ct = resp.headers.get("content-type", "").lower()
                                if resp.status_code != 200 or "text/html" in ct:
                                    continue
                                chunks: list[bytes] = []
                                total = 0
                                cap = min(guard.config.max_response_bytes, 524_288)
                                async for chunk in resp.aiter_bytes(chunk_size=16384):
                                    remaining = cap - total
                                    if remaining <= 0:
                                        break
                                    chunks.append(chunk[:remaining])
                                    total += min(len(chunk), remaining)
                                js_text = b"".join(chunks).decode("utf-8", errors="replace")
                    except (httpx.HTTPError, TimeoutError, OSError):
                        continue

                if not js_text:
                    continue
                bundles_inspected += 1
                b_findings, b_routes, b_maps, b_secrets = _scan_js_bundle_content(
                    js_url, js_text, tech_stack=tech_stack
                )
                findings.extend(b_findings)
                secrets_found += b_secrets
                for r in b_routes:
                    if r not in js_endpoints:
                        js_endpoints.append(r)
                for sm in b_maps:
                    if sm not in source_maps_discovered:
                        source_maps_discovered.append(sm)

    # TECH-001: Outdated/EOL servers & JS libraries
    flagged_outdated: set[str] = set()
    for tech in tech_stack:
        outdated = _is_outdated_tech(tech.name, tech.version)
        if outdated and tech.name.lower() not in flagged_outdated:
            flagged_outdated.add(tech.name.lower())
            severity, note = outdated
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=origin_url,
                    check_id="TECH-001",
                    title=f"Outdated or EOL software version detected ({tech.name} {tech.version})",
                    category="tech",
                    severity=severity,
                    confidence=0.88,
                    evidence={
                        "component": tech.name,
                        "category": tech.category,
                        "version": tech.version,
                        "reason": note,
                        "source_evidence": tech.evidence,
                    },
                    raw_evidence=tech.model_dump(mode="json"),
                    impact=note,
                    recommendation=f"Upgrade {tech.name} to a currently supported patched release and review vendor security advisories.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("TECH-001"),
                )
            )

    intel = {
        "tech_stack": tech_stack,
        "waf_cdn": waf_cdn,
        "js_endpoints": sorted(js_endpoints)[:40],
        "js_bundles_inspected": bundles_inspected,
        "source_maps_discovered": source_maps_discovered[:6],
        "js_secrets_found": secrets_found,
    }
    return findings, intel
