"""Deterministic HTTP security header, deep CSP AST, and banner disclosure checks."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import AssetRecord, Finding, FindingSource, Severity

VERSION_RE = re.compile(r"\d+\.\d+")
SENSITIVE_PATH_KEYWORDS = ("login", "signin", "auth", "account", "profile", "dashboard", "billing")
WEAK_REFERRER_POLICIES = {"unsafe-url", "no-referrer-when-downgrade"}


def parse_csp(csp_value: str) -> dict[str, list[str]]:
    """Parse Content-Security-Policy header into directive -> token list."""
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        directive_name = tokens[0].lower()
        if directive_name not in directives:
            directives[directive_name] = [t.strip() for t in tokens[1:]]
    return directives


_CSP_NONCE_OR_HASH_RE = re.compile(r"^'(?:nonce-[^']+|sha(?:256|384|512)-[A-Za-z0-9+/=_-]+)'$", re.IGNORECASE)
_VALID_XFO_TOKENS = frozenset({"deny", "sameorigin"})


def _has_valid_frame_ancestors(csp_directives: dict[str, list[str]]) -> bool:
    """Return True when frame-ancestors is present and does not allow wildcard '*'."""
    fa_tokens = csp_directives.get("frame-ancestors")
    if not fa_tokens:
        return False
    return "*" not in fa_tokens


def analyze_csp_weaknesses(directives: dict[str, list[str]]) -> list[str]:
    """Identify objective CSP misconfigurations (CSP Level 3 nonce/hash/strict-dynamic aware)."""
    issues: list[str] = []
    script_src = directives.get("script-src") or directives.get("default-src") or []
    script_src_low = [tok.lower() for tok in script_src]
    has_nonce_or_hash = any(_CSP_NONCE_OR_HASH_RE.match(tok) for tok in script_src)
    has_strict_dynamic = "'strict-dynamic'" in script_src_low

    # Per CSP Level 2/3, browsers ignore 'unsafe-inline' when a nonce or hash source is present
    if "'unsafe-inline'" in script_src_low and not has_nonce_or_hash:
        issues.append("script-src/default-src permits 'unsafe-inline', weakening XSS defense")
    if "'unsafe-eval'" in script_src_low:
        issues.append("script-src/default-src permits 'unsafe-eval'")
    # Per CSP Level 3, 'strict-dynamic' causes browsers to ignore host/scheme/wildcard allowlists
    if "*" in script_src_low and not has_strict_dynamic:
        issues.append("script-src/default-src allows wildcard '*' script origins")
    if "data:" in script_src_low and not has_strict_dynamic:
        issues.append("script-src/default-src permits 'data:' URIs")
    if "object-src" not in directives and "'none'" not in [t.lower() for t in directives.get("default-src", [])]:
        issues.append("object-src directive is not restricted to 'none'")
    if "base-uri" not in directives:
        issues.append("base-uri directive is absent (allows <base> tag injection if HTML injection occurs)")
    return issues


def run_header_checks(assets: list[AssetRecord]) -> list[Finding]:
    """Evaluate response headers across discovered in-scope assets."""
    findings: list[Finding] = []

    for asset in assets:
        if asset.status_code is None or asset.status_code >= 500 or asset.status_code in (403, 404) or asset.error:
            continue
        # Only evaluate browser-facing HTML/API responses for security headers
        if asset.page_type not in ("html", "api_json"):
            continue

        headers = {k.lower(): v for k, v in asset.headers.items()}
        is_https = urlparse(asset.final_url).scheme == "https"
        csp_raw = headers.get("content-security-policy")
        csp_directives = parse_csp(csp_raw) if csp_raw else {}

        # 1. Content-Security-Policy (HTML responses)
        if asset.page_type == "html":
            if not csp_raw:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="WEB-HEADER-001",
                        title="Security header not observed: Content-Security-Policy",
                        category="headers",
                        severity=Severity.MEDIUM,
                        confidence=0.96,
                        evidence={
                            "response_status": asset.status_code,
                            "header": "Content-Security-Policy",
                            "observed": False,
                        },
                        raw_evidence={"headers": headers, "status_code": asset.status_code},
                        impact="Potentially reduced browser-side defense in depth against cross-site scripting and unauthorized resource loading.",
                        recommendation="Inventory required scripts/styles/frames and deploy a staged Content-Security-Policy (starting with Report-Only).",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("WEB-HEADER-001"),
                    )
                )
            else:
                weaknesses = analyze_csp_weaknesses(csp_directives)
                if weaknesses:
                    high_risk = any(
                        "'unsafe-inline'" in w
                        or "wildcard" in w
                        or "'unsafe-eval'" in w
                        or "'data:'" in w
                        for w in weaknesses
                    )
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=asset.final_url,
                            check_id="WEB-HEADER-002",
                            title=(
                                "Weak Content-Security-Policy directives detected"
                                if high_risk
                                else "Content-Security-Policy hardening note (missing base-uri/object-src)"
                            ),
                            category="headers",
                            severity=Severity.MEDIUM if high_risk else Severity.INFO,
                            confidence=0.95 if high_risk else 0.90,
                            evidence={
                                "header": "Content-Security-Policy",
                                "observed_value": csp_raw[:500],
                                "weaknesses": weaknesses,
                                "minor_hardening_only": not high_risk,
                            },
                            raw_evidence={"csp": csp_raw, "parsed_directives": csp_directives},
                            impact=(
                                "Permissive CSP directives such as 'unsafe-inline', 'unsafe-eval', or wildcards reduce XSS mitigation effectiveness."
                                if high_risk
                                else "The site enforces a CSP policy, though restricting object-src and base-uri provides incremental defense-in-depth hardening."
                            ),
                            recommendation=(
                                "Replace 'unsafe-inline'/'unsafe-eval' with cryptographic nonces or hashes, set object-src 'none', and restrict base-uri."
                                if high_risk
                                else "Add \"object-src 'none'\" and \"base-uri 'self'\" (or 'none') to complete CSP hardening."
                            ),
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("WEB-HEADER-002"),
                        )
                    )

        # 2. Strict-Transport-Security (HSTS) on HTTPS origins
        hsts = headers.get("strict-transport-security")
        if is_https:
            if not hsts:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="WEB-HEADER-003",
                        title="Strict-Transport-Security (HSTS) header not observed",
                        category="headers",
                        severity=Severity.MEDIUM,
                        confidence=0.96,
                        evidence={
                            "response_status": asset.status_code,
                            "header": "Strict-Transport-Security",
                            "observed": False,
                            "scheme": "https",
                        },
                        raw_evidence={"headers": headers},
                        impact="Browsers are not instructed to enforce HTTPS-only connections, leaving first-hop visits open to protocol downgrade.",
                        recommendation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' after verifying full HTTPS support.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("WEB-HEADER-003"),
                    )
                )
            else:
                match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
                max_age = int(match.group(1)) if match else 0
                if max_age < 15_552_000:
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=asset.final_url,
                            check_id="WEB-HEADER-003",
                            title="Strict-Transport-Security max-age is shorter than recommended (180 days)",
                            category="headers",
                            severity=Severity.LOW,
                            confidence=0.95,
                            evidence={
                                "header": "Strict-Transport-Security",
                                "observed_value": hsts,
                                "max_age_seconds": max_age,
                                "recommended_min_seconds": 15_552_000,
                            },
                            raw_evidence={"strict-transport-security": hsts},
                            impact="Short HSTS lifetimes expire quickly, reducing protection for returning visitors.",
                            recommendation="Increase HSTS max-age to at least 31536000 seconds (1 year).",
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("WEB-HEADER-003"),
                        )
                    )

        # 3. Clickjacking protection (valid X-Frame-Options DENY/SAMEORIGIN OR non-wildcard CSP frame-ancestors)
        if asset.page_type == "html":
            xfo_raw = headers.get("x-frame-options", "").strip().lower()
            has_valid_xfo = xfo_raw in _VALID_XFO_TOKENS
            has_frame_ancestors = _has_valid_frame_ancestors(csp_directives)
            if not has_valid_xfo and not has_frame_ancestors:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="WEB-HEADER-004",
                        title="Missing clickjacking defense (X-Frame-Options / CSP frame-ancestors)",
                        category="headers",
                        severity=Severity.LOW,
                        confidence=0.96,
                        evidence={
                            "x_frame_options_observed": bool(xfo_raw),
                            "x_frame_options_value": headers.get("x-frame-options"),
                            "csp_frame_ancestors_observed": "frame-ancestors" in csp_directives,
                            "response_status": asset.status_code,
                        },
                        raw_evidence={"headers": headers},
                        impact="Pages may be embedded inside cross-origin iframes, enabling UI redressing / clickjacking on interactive actions.",
                        recommendation="Set CSP 'frame-ancestors 'none'' (or ''self'') and 'X-Frame-Options: DENY' or 'SAMEORIGIN'.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("WEB-HEADER-004"),
                    )
                )

        # 4. X-Content-Type-Options
        xcto = headers.get("x-content-type-options", "").strip().lower()
        if xcto != "nosniff":
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="WEB-HEADER-005",
                    title="X-Content-Type-Options: nosniff not observed",
                    category="headers",
                    severity=Severity.LOW,
                    confidence=0.97,
                    evidence={
                        "header": "X-Content-Type-Options",
                        "observed_value": headers.get("x-content-type-options"),
                        "expected": "nosniff",
                    },
                    raw_evidence={"headers": headers},
                    impact="Legacy or permissive MIME sniffing could reinterpret non-executable content as executable script or stylesheet.",
                    recommendation="Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("WEB-HEADER-005"),
                )
            )

        # 5. Referrer-Policy (HTML)
        if asset.page_type == "html":
            ref_policy = headers.get("referrer-policy", "").strip().lower()
            if not ref_policy:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="WEB-HEADER-006",
                        title="Referrer-Policy header not observed",
                        category="headers",
                        severity=Severity.INFO,
                        confidence=0.95,
                        evidence={"header": "Referrer-Policy", "observed": False},
                        raw_evidence={"headers": headers},
                        impact="Default browser referrer behavior may leak path or query parameters when navigating to external destinations.",
                        recommendation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("WEB-HEADER-006"),
                    )
                )
            elif ref_policy in WEAK_REFERRER_POLICIES:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="WEB-HEADER-006",
                        title=f"Permissive Referrer-Policy configured ({ref_policy})",
                        category="headers",
                        severity=Severity.LOW,
                        confidence=0.95,
                        evidence={"header": "Referrer-Policy", "observed_value": ref_policy},
                        raw_evidence={"referrer-policy": ref_policy},
                        impact="Full URLs including sensitive query parameters may be exposed to third-party origins.",
                        recommendation="Tighten Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("WEB-HEADER-006"),
                    )
                )

            # 6. Permissions-Policy
            if "permissions-policy" not in headers:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="WEB-HEADER-007",
                        title="Permissions-Policy header not observed",
                        category="headers",
                        severity=Severity.INFO,
                        confidence=0.94,
                        evidence={"header": "Permissions-Policy", "observed": False},
                        raw_evidence={"headers": headers},
                        impact="Browser features such as camera, microphone, and geolocation are not explicitly restricted by policy.",
                        recommendation="Add a least-privilege Permissions-Policy header disabling unused browser capabilities.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("WEB-HEADER-007"),
                    )
                )

        # 7. Server / Technology Banner Disclosure
        disclosed: dict[str, str] = {}
        server_val = headers.get("server", "")
        if server_val and VERSION_RE.search(server_val):
            disclosed["server"] = server_val
        for hdr in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
            if headers.get(hdr):
                disclosed[hdr] = headers[hdr]
        if disclosed:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="INFO-001",
                    title="Server or framework version disclosed in HTTP response headers",
                    category="info_disclosure",
                    severity=Severity.LOW,
                    confidence=0.97,
                    evidence={"disclosed_headers": disclosed},
                    raw_evidence={"disclosed_headers": disclosed},
                    impact="Exposing exact software versions accelerates attacker fingerprinting and targeted CVE lookup.",
                    recommendation="Strip or genericize Server, X-Powered-By, and framework version banners at the web server or reverse proxy.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("INFO-001"),
                )
            )

        # 8. Sensitive Cache-Control check on auth/account endpoints
        path_lower = urlparse(asset.final_url).path.lower()
        if any(kw in path_lower for kw in SENSITIVE_PATH_KEYWORDS):
            cc = headers.get("cache-control", "").lower()
            if "no-store" not in cc:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="INFO-002",
                        title="Sensitive page missing 'Cache-Control: no-store'",
                        category="info_disclosure",
                        severity=Severity.LOW,
                        confidence=0.85,
                        evidence={
                            "path": path_lower,
                            "cache_control": headers.get("cache-control", "<absent>"),
                        },
                        raw_evidence={"cache-control": headers.get("cache-control")},
                        impact="Shared proxies or local browser caches might retain sensitive authentication or account content.",
                        recommendation="Send 'Cache-Control: no-store, private' on login, account, and authenticated responses.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("INFO-002"),
                    )
                )

    return findings
