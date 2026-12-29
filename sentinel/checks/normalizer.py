"""Finding normalization, deterministic fingerprinting, deduplication, and 5-pillar scoring."""

from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import urlparse

from sentinel.models import (
    SEVERITY_ORDER,
    AssetRecord,
    DeepIntel,
    Finding,
    PassedControl,
    PillarScore,
    PromptInjectionEvent,
    RedirectHop,
    ReviewStatus,
    ScanSummary,
    Severity,
    TLSInfo,
)

# 5-Pillar Calibrated Rubric definitions totaling 100 points.
PILLAR_DEFINITIONS: list[tuple[str, str, float]] = [
    ("transport_tls", "Transport & TLS", 25.0),
    ("defense_headers", "Defense Headers", 25.0),
    ("cookies_sessions", "Cookies & Sessions", 20.0),
    ("app_cors_content", "App/CORS/Content", 20.0),
    ("trust_dns", "Trust & DNS", 10.0),
]

PILLAR_MAX_INFO_PENALTY: dict[str, float] = {
    "transport_tls": 1.0,
    "defense_headers": 1.5,
    "cookies_sessions": 1.5,
    "app_cors_content": 1.5,
    "trust_dns": 1.5,
}

CHECK_TO_PILLAR: dict[str, str] = {
    # Transport & TLS (25)
    "TLS-001": "transport_tls",
    "TLS-002": "transport_tls",
    "TLS-003": "transport_tls",
    "TLS-004": "transport_tls",
    "TLS-005": "transport_tls",
    "TLS-006": "transport_tls",
    "REDIR-002": "transport_tls",
    # Defense Headers (25)
    "WEB-HEADER-001": "defense_headers",
    "WEB-HEADER-002": "defense_headers",
    "WEB-HEADER-003": "defense_headers",
    "WEB-HEADER-004": "defense_headers",
    "WEB-HEADER-005": "defense_headers",
    "WEB-HEADER-006": "defense_headers",
    "WEB-HEADER-007": "defense_headers",
    "WEB-HEADER-008": "defense_headers",
    # Cookies & Sessions (20)
    "COOKIE-001": "cookies_sessions",
    "COOKIE-002": "cookies_sessions",
    "COOKIE-003": "cookies_sessions",
    "COOKIE-004": "cookies_sessions",
    # App / CORS / Content (20)
    "CORS-001": "app_cors_content",
    "CORS-002": "app_cors_content",
    "REDIR-001": "app_cors_content",
    "REDIR-003": "app_cors_content",
    "DOM-001": "app_cors_content",
    "DOM-002": "app_cors_content",
    "DOM-003": "app_cors_content",
    "DOM-004": "app_cors_content",
    "DOM-005": "app_cors_content",
    "INFO-002": "app_cors_content",
    "INFO-003": "app_cors_content",
    "EXPOSURE-001": "app_cors_content",
    "EXPOSURE-002": "app_cors_content",
    "EXPOSURE-003": "app_cors_content",
    "EXPOSURE-004": "app_cors_content",
    "EXPOSURE-005": "app_cors_content",
    "API-001": "app_cors_content",
    "API-002": "app_cors_content",
    "API-003": "app_cors_content",
    "API-004": "app_cors_content",
    "API-005": "app_cors_content",
    "API-006": "app_cors_content",
    "TECH-002": "app_cors_content",
    "TECH-004": "app_cors_content",
    # Trust & DNS (10)
    "DNS-001": "trust_dns",
    "DNS-002": "trust_dns",
    "DNS-003": "trust_dns",
    "DNS-004": "trust_dns",
    "DNS-005": "trust_dns",
    "DNS-006": "trust_dns",
    "EXPOSURE-006": "trust_dns",
    "TECH-001": "trust_dns",
    "TECH-003": "trust_dns",
    "INFO-001": "trust_dns",
    "INFO-004": "trust_dns",
    "INFO-005": "trust_dns",
    "AI-SEC-001": "trust_dns",
}

# Fixed, capped penalty deducted ONCE per unique check_id (never multiplied across pages).
UNIQUE_CHECK_PENALTY: dict[str, dict[Severity, float]] = {
    # Transport & TLS
    "TLS-001": {Severity.HIGH: 16.0, Severity.CRITICAL: 20.0},
    "TLS-002": {Severity.MEDIUM: 5.0, Severity.LOW: 2.0},
    "TLS-003": {Severity.HIGH: 12.0, Severity.MEDIUM: 6.0},
    "TLS-004": {Severity.HIGH: 12.0, Severity.MEDIUM: 6.0},
    "TLS-005": {Severity.HIGH: 12.0, Severity.LOW: 2.0},
    "TLS-006": {Severity.HIGH: 12.0, Severity.MEDIUM: 6.0},
    "REDIR-002": {Severity.HIGH: 10.0, Severity.MEDIUM: 5.0},
    # Defense Headers
    "WEB-HEADER-001": {Severity.MEDIUM: 7.0, Severity.LOW: 3.0},
    "WEB-HEADER-002": {Severity.MEDIUM: 5.0, Severity.LOW: 2.0, Severity.INFO: 2.0},
    "WEB-HEADER-003": {Severity.MEDIUM: 4.0, Severity.LOW: 1.5},
    "WEB-HEADER-004": {Severity.LOW: 3.0, Severity.MEDIUM: 4.0},
    "WEB-HEADER-005": {Severity.LOW: 2.5, Severity.MEDIUM: 3.5},
    "WEB-HEADER-006": {Severity.LOW: 2.0, Severity.INFO: 0.5},
    "WEB-HEADER-007": {Severity.INFO: 0.5, Severity.LOW: 1.5},
    "WEB-HEADER-008": {Severity.INFO: 0.5, Severity.LOW: 1.5},
    # Cookies & Sessions
    "COOKIE-001": {Severity.MEDIUM: 5.0, Severity.LOW: 2.0, Severity.INFO: 0.5},
    "COOKIE-002": {Severity.MEDIUM: 5.0, Severity.LOW: 2.0, Severity.INFO: 0.5},
    "COOKIE-003": {Severity.MEDIUM: 4.0, Severity.LOW: 1.5, Severity.INFO: 0.5},
    "COOKIE-004": {Severity.LOW: 2.0, Severity.MEDIUM: 3.5},
    # App / CORS / Content
    "CORS-001": {Severity.HIGH: 10.0, Severity.CRITICAL: 14.0},
    "CORS-002": {Severity.LOW: 2.0, Severity.MEDIUM: 4.0},
    "REDIR-001": {Severity.LOW: 2.5, Severity.MEDIUM: 4.0},
    "REDIR-003": {Severity.INFO: 0.5, Severity.LOW: 1.5},
    "DOM-001": {Severity.HIGH: 10.0, Severity.LOW: 2.5},
    "DOM-002": {Severity.LOW: 2.0, Severity.INFO: 0.5},
    "DOM-003": {Severity.HIGH: 10.0, Severity.MEDIUM: 5.0},
    "DOM-004": {Severity.MEDIUM: 4.0, Severity.LOW: 1.5},
    "DOM-005": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    "INFO-002": {Severity.LOW: 1.5, Severity.MEDIUM: 3.0},
    "INFO-003": {Severity.HIGH: 10.0, Severity.CRITICAL: 14.0},
    "EXPOSURE-001": {Severity.CRITICAL: 16.0, Severity.HIGH: 12.0},
    "EXPOSURE-002": {Severity.CRITICAL: 16.0, Severity.HIGH: 12.0},
    "EXPOSURE-003": {Severity.HIGH: 9.0, Severity.MEDIUM: 5.0},
    "EXPOSURE-004": {Severity.MEDIUM: 3.5, Severity.LOW: 1.5},
    "EXPOSURE-005": {Severity.LOW: 2.0, Severity.INFO: 0.5},
    "EXPOSURE-006": {Severity.INFO: 0.0, Severity.LOW: 0.5},
    "API-001": {Severity.MEDIUM: 4.0, Severity.LOW: 2.0},
    "API-002": {Severity.HIGH: 10.0, Severity.MEDIUM: 5.0},
    "API-003": {Severity.MEDIUM: 3.5, Severity.LOW: 1.5},
    "API-004": {Severity.MEDIUM: 3.5, Severity.LOW: 1.5},
    "API-005": {Severity.MEDIUM: 4.5, Severity.LOW: 2.0},
    "API-006": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    "TECH-001": {Severity.MEDIUM: 3.5, Severity.LOW: 1.5},
    "TECH-002": {Severity.CRITICAL: 14.0, Severity.HIGH: 9.0},
    "TECH-003": {Severity.INFO: 0.0, Severity.LOW: 0.5},
    "TECH-004": {Severity.LOW: 1.5, Severity.INFO: 0.5},
    # Trust & DNS
    "DNS-001": {Severity.LOW: 2.5, Severity.MEDIUM: 4.0},
    "DNS-002": {Severity.LOW: 2.5, Severity.MEDIUM: 4.0},
    "DNS-003": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    "DNS-004": {Severity.MEDIUM: 3.5, Severity.LOW: 1.5},
    "DNS-005": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    "DNS-006": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    "INFO-001": {Severity.LOW: 2.0, Severity.INFO: 0.5},
    "INFO-004": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    "INFO-005": {Severity.INFO: 0.5, Severity.LOW: 1.0},
    # PromptGuard successfully neutralized payload; telemetry only, no posture penalty.
    "AI-SEC-001": {Severity.INFO: 0.0, Severity.LOW: 0.0},
}

DEFAULT_SEVERITY_PENALTY: dict[Severity, float] = {
    Severity.CRITICAL: 14.0,
    Severity.HIGH: 9.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.5,
}


def compute_fingerprint(finding: Finding) -> str:
    """Create a stable deterministic fingerprint across repeat scans and retests."""
    parsed = urlparse(finding.asset)
    asset_key = f"{parsed.scheme}://{(parsed.hostname or '').lower()}:{parsed.port or ''}{parsed.path or '/'}"

    # Discriminator ensures two cookies or two headers on the same asset stay distinct!
    disc_parts: list[str] = []
    ev = finding.evidence or {}
    for key in ("header", "cookie_name", "redirect_target", "form_action", "pattern", "domain", "zap_plugin_id"):
        if key in ev and ev[key]:
            disc_parts.append(f"{key}={ev[key]}")
    if not disc_parts:
        disc_parts.append(finding.title.lower().strip())

    raw = f"{finding.check_id}|{asset_key}|{'|'.join(disc_parts)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def normalize_and_deduplicate(raw_findings: list[Finding], *, exposure: str = "public") -> list[Finding]:
    """Deduplicate findings by deterministic fingerprint, sort cleanly, and assign F-0001 IDs."""
    deduped: dict[str, Finding] = {}

    for finding in raw_findings:
        fp = finding.fingerprint or compute_fingerprint(finding)
        finding.fingerprint = fp
        finding.exposure = exposure
        if not finding.raw_evidence:
            finding.raw_evidence = dict(finding.evidence)

        if fp in deduped:
            existing = deduped[fp]
            # Keep higher severity first, then higher confidence deterministically
            if (SEVERITY_ORDER[finding.severity], finding.confidence) > (
                SEVERITY_ORDER[existing.severity],
                existing.confidence,
            ):
                deduped[fp] = finding
        else:
            deduped[fp] = finding

    ordered = sorted(
        deduped.values(),
        key=lambda f: (
            -SEVERITY_ORDER[f.severity],
            -f.confidence,
            f.check_id,
            f.asset,
            f.fingerprint,
        ),
    )

    for idx, finding in enumerate(ordered, start=1):
        finding.finding_id = f"F-{idx:04d}"

    return ordered


def score_to_grade(score: float) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 82:
        return "B+"
    if score >= 74:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _pillar_status(pct: float) -> str:
    if pct >= 90.0:
        return "strong"
    if pct >= 75.0:
        return "good"
    if pct >= 50.0:
        return "needs_attention"
    return "critical"


def _csp_coverage_ratio(assets: list[AssetRecord]) -> float:
    html_assets = [
        a
        for a in assets
        if a.page_type == "html" and a.status_code is not None and a.status_code < 500 and not a.error
    ]
    if not html_assets:
        return 0.0
    with_csp = sum(
        1 for a in html_assets if any(k.lower() == "content-security-policy" for k in a.headers)
    )
    return with_csp / len(html_assets)


def _is_minor_csp_finding(finding: Finding) -> bool:
    ev = finding.evidence or {}
    if ev.get("minor_hardening_only") is True:
        return True
    weaknesses = ev.get("weaknesses")
    if isinstance(weaknesses, list) and weaknesses:
        return not any(
            "'unsafe-inline'" in str(w)
            or "'unsafe-eval'" in str(w)
            or "wildcard" in str(w)
            or "'data:'" in str(w)
            for w in weaknesses
        )
    return finding.severity in (Severity.LOW, Severity.INFO)


def _check_penalty_for_group(
    check_id: str,
    group_findings: list[Finding],
    *,
    csp_coverage: float,
) -> tuple[float, bool]:
    """Return (penalty_points, is_info_only) for a single unique check_id."""
    max_sev = max((f.severity for f in group_findings), key=lambda s: SEVERITY_ORDER[s])

    if check_id == "WEB-HEADER-001":
        # Avoid double-penalizing CSP when >50% of HTML pages already enforce CSP.
        if csp_coverage > 0.5:
            return (1.5, False)
        return (7.0, False)

    if check_id == "WEB-HEADER-002":
        all_minor = all(_is_minor_csp_finding(f) for f in group_findings)
        if all_minor:
            return (2.0, False)
        return (5.0, False)

    if check_id == "AI-SEC-001":
        return (0.0, True)

    table = UNIQUE_CHECK_PENALTY.get(check_id)
    if table is not None and max_sev in table:
        return (table[max_sev], max_sev == Severity.INFO)
    return (DEFAULT_SEVERITY_PENALTY[max_sev], max_sev == Severity.INFO)


def _build_passed_controls(
    active_findings: list[Finding],
    assets: list[AssetRecord],
    *,
    tls_info: TLSInfo | None,
    dns_posture: dict[str, Any] | None,
    redirect_graph: list[RedirectHop] | None,
    prompt_injections: list[PromptInjectionEvent],
    deep_intel: DeepIntel | None = None,
) -> list[PassedControl]:
    """Deterministically enumerate security controls verified as passing."""
    active_ids = {f.check_id for f in active_findings}
    passed: list[PassedControl] = []

    def _has_header(name: str, expected_substring: str | None = None, *, page_types: tuple[str, ...] = ("html", "api_json")) -> bool:
        target_low = name.lower()
        for a in assets:
            if a.status_code is None or a.status_code >= 500 or a.error:
                continue
            if a.page_type not in page_types:
                continue
            for k, v in a.headers.items():
                if k.lower() == target_low:
                    if expected_substring is None or expected_substring in v.lower():
                        return True
        return False

    def _has_valid_clickjacking_defense() -> bool:
        valid_xfo = {"deny", "sameorigin"}
        for a in assets:
            if a.status_code is None or a.status_code >= 500 or a.status_code in (403, 404) or a.error:
                continue
            if a.page_type != "html":
                continue
            low_hdrs = {k.lower(): v for k, v in a.headers.items()}
            xfo_val = low_hdrs.get("x-frame-options", "").strip().lower()
            if xfo_val in valid_xfo:
                return True
            csp_val = low_hdrs.get("content-security-policy", "")
            for part in csp_val.split(";"):
                tokens = part.strip().split()
                if tokens and tokens[0].lower() == "frame-ancestors":
                    sources = [t.lower() for t in tokens[1:]]
                    if sources and "*" not in sources:
                        return True
        return False

    # 1. TLS 1.2/1.3
    if tls_info and tls_info.https_enabled and tls_info.protocol_version in ("TLSv1.2", "TLSv1.3"):
        cipher_note = f" ({tls_info.cipher_name})" if tls_info.cipher_name else ""
        passed.append(
            PassedControl(
                control_id="TLS-1.2+",
                title=f"Modern TLS ({tls_info.protocol_version})",
                pillar="transport_tls",
                detail=f"Encrypted transport negotiated {tls_info.protocol_version}{cipher_note}.",
            )
        )

    # 2. Trusted Certificate
    if (
        tls_info
        and tls_info.https_enabled
        and tls_info.verified is True
        and (tls_info.days_until_expiry is None or tls_info.days_until_expiry > 0)
        and "TLS-004" not in active_ids
        and "TLS-005" not in active_ids
    ):
        days_note = (
            f" Valid for {tls_info.days_until_expiry} more day(s)."
            if tls_info.days_until_expiry is not None
            else ""
        )
        passed.append(
            PassedControl(
                control_id="TLS-CERT",
                title="Trusted TLS Certificate",
                pillar="transport_tls",
                detail=f"Certificate chain verified against a trusted CA.{days_note}",
            )
        )

    # 3. HTTP -> HTTPS Redirect
    has_downgrade = any(h.protocol_downgrade for h in (redirect_graph or []))
    if tls_info and tls_info.http_redirects_to_https is True and not has_downgrade and "TLS-002" not in active_ids:
        passed.append(
            PassedControl(
                control_id="TLS-REDIRECT",
                title="HTTP-to-HTTPS Redirect",
                pillar="transport_tls",
                detail="Plaintext HTTP requests automatically upgrade to HTTPS without protocol downgrade.",
            )
        )

    # 4. HSTS
    if _has_header("strict-transport-security") and "WEB-HEADER-003" not in active_ids:
        passed.append(
            PassedControl(
                control_id="HDR-HSTS",
                title="HSTS Enforced",
                pillar="defense_headers",
                detail="Strict-Transport-Security observed with compliant max-age.",
            )
        )

    # 5. Clickjacking Defense
    html_exists = any(a.page_type == "html" and a.status_code is not None and not a.error for a in assets)
    if html_exists and "WEB-HEADER-004" not in active_ids and _has_valid_clickjacking_defense():
        passed.append(
            PassedControl(
                control_id="HDR-CLICKJACK",
                title="Clickjacking Defense",
                pillar="defense_headers",
                detail="X-Frame-Options or CSP frame-ancestors protects HTML pages from framing attacks.",
            )
        )

    # 6. X-Content-Type-Options: nosniff
    if _has_header("x-content-type-options", "nosniff") and "WEB-HEADER-005" not in active_ids:
        passed.append(
            PassedControl(
                control_id="HDR-NOSNIFF",
                title="MIME Sniffing Protection",
                pillar="defense_headers",
                detail="X-Content-Type-Options: nosniff observed across responses.",
            )
        )

    # 7. No Dangerous CORS
    if assets and "CORS-001" not in active_ids:
        passed.append(
            PassedControl(
                control_id="CORS-SAFE",
                title="No Dangerous CORS",
                pillar="app_cors_content",
                detail="No wildcard Access-Control-Allow-Origin combined with credentials observed.",
            )
        )

    # 8. No Mixed Content
    has_https_html = any(
        a.page_type == "html" and urlparse(a.final_url).scheme == "https" and a.status_code is not None and not a.error
        for a in assets
    )
    if has_https_html and "DOM-001" not in active_ids:
        passed.append(
            PassedControl(
                control_id="DOM-NO-MIXED",
                title="No Mixed Content",
                pillar="app_cors_content",
                detail="No plaintext HTTP subresources observed on HTTPS pages.",
            )
        )

    # 9. No HTML Secret Leaks
    if html_exists and "INFO-003" not in active_ids:
        passed.append(
            PassedControl(
                control_id="INFO-NO-LEAKS",
                title="No HTML Secret Leaks",
                pillar="app_cors_content",
                detail="No API keys, passwords, or debug credentials detected in HTML comments.",
            )
        )

    # 10. SPF
    if dns_posture and dns_posture.get("spf") and "DNS-001" not in active_ids:
        passed.append(
            PassedControl(
                control_id="DNS-SPF",
                title="SPF Record Published",
                pillar="trust_dns",
                detail=f"Valid v=spf1 record observed for {dns_posture.get('domain', 'domain')}.",
            )
        )

    # 11. DMARC
    if dns_posture and dns_posture.get("dmarc") and "DNS-002" not in active_ids:
        passed.append(
            PassedControl(
                control_id="DNS-DMARC",
                title="DMARC Policy Published",
                pillar="trust_dns",
                detail=f"Valid v=dmarc1 policy observed for _dmarc.{dns_posture.get('domain', 'domain')}.",
            )
        )

    # 12. No Exposed .git/.env
    if (
        deep_intel is not None
        and "sensitive_exposure" in deep_intel.modules_executed
        and "EXPOSURE-001" not in active_ids
        and "EXPOSURE-002" not in active_ids
    ):
        passed.append(
            PassedControl(
                control_id="EXP-NO-GIT-ENV",
                title="No Exposed .git/.env",
                pillar="app_cors_content",
                detail="Verified /.git/HEAD and /.env are not publicly exposed with sensitive signatures.",
            )
        )

    # 13. Strict DMARC Enforcement
    if dns_posture and dns_posture.get("dmarc") and "DNS-002" not in active_ids and "DNS-005" not in active_ids:
        dmarc_joined = " ".join(str(r).lower() for r in dns_posture["dmarc"])
        if "p=reject" in dmarc_joined or "p=quarantine" in dmarc_joined:
            policy = "p=reject" if "p=reject" in dmarc_joined else "p=quarantine"
            passed.append(
                PassedControl(
                    control_id="DNS-DMARC-STRICT",
                    title="Strict DMARC Enforcement",
                    pillar="trust_dns",
                    detail=f"DMARC enforces {policy} anti-spoofing policy for {dns_posture.get('domain', 'domain')}.",
                )
            )

    # 14. WAF/CDN Edge Detected
    if deep_intel is not None and deep_intel.waf_cdn:
        passed.append(
            PassedControl(
                control_id="EDGE-WAF-CDN",
                title="WAF/CDN Edge Detected",
                pillar="trust_dns",
                detail=f"Edge protection/CDN fingerprints observed: {', '.join(deep_intel.waf_cdn)}.",
            )
        )

    # 15. No Hardcoded JS Secrets
    if deep_intel is not None and deep_intel.js_bundles_inspected > 0 and "TECH-002" not in active_ids:
        passed.append(
            PassedControl(
                control_id="TECH-NO-JS-SECRETS",
                title="No Hardcoded JS Secrets",
                pillar="app_cors_content",
                detail=f"Scanned {deep_intel.js_bundles_inspected} first-party JS bundle(s) with no hardcoded secret patterns detected.",
            )
        )

    # 16. PromptGuard Clean
    if not prompt_injections and "AI-SEC-001" not in active_ids:
        passed.append(
            PassedControl(
                control_id="AI-PROMPTGUARD",
                title="PromptGuard Clean",
                pillar="trust_dns",
                detail="No adversarial prompt-injection payloads observed in scanned responses.",
            )
        )
    elif prompt_injections:
        passed.append(
            PassedControl(
                control_id="AI-PROMPTGUARD",
                title="PromptGuard Neutralized Payloads",
                pillar="trust_dns",
                detail=f"Detected and isolated {len(prompt_injections)} prompt-injection payload(s) with zero scope escape.",
            )
        )

    return passed


def compute_scan_summary(
    findings: list[Finding],
    assets: list[AssetRecord],
    *,
    requests_sent: int,
    blocked_out_of_scope: int,
    prompt_injections: list[PromptInjectionEvent],
    executive_summary: str = "",
    tls_info: TLSInfo | None = None,
    dns_posture: dict[str, Any] | None = None,
    redirect_graph: list[RedirectHop] | None = None,
    deep_intel: DeepIntel | None = None,
) -> ScanSummary:
    """Calculate deterministic 5-pillar posture score, passed controls, and compliance tally."""
    counts = {sev.value: 0 for sev in Severity}
    owasp_counts: dict[str, int] = {}
    iso_counts: dict[str, int] = {}
    nist_counts: dict[str, int] = {}

    active_findings: list[Finding] = []
    by_check_id: dict[str, list[Finding]] = {}
    verified_triaged = 0
    total_triaged = 0

    for f in findings:
        if f.status == ReviewStatus.FALSE_POSITIVE:
            continue
        active_findings.append(f)
        counts[f.severity.value] += 1
        by_check_id.setdefault(f.check_id, []).append(f)

        owasp_cat = f.compliance.owasp_top10_2025
        owasp_counts[owasp_cat] = owasp_counts.get(owasp_cat, 0) + 1
        for ctrl in f.compliance.iso27001_2022:
            iso_counts[ctrl] = iso_counts.get(ctrl, 0) + 1
        for ctrl in f.compliance.nist_csf_2:
            nist_counts[ctrl] = nist_counts.get(ctrl, 0) + 1

        if f.ai_triage is not None:
            total_triaged += 1
            if f.ai_triage.grounding_verified and f.ai_triage.severity_ceiling_respected:
                verified_triaged += 1

    # Compute 5-pillar penalties: deduct ONCE per unique check_id, capping Info drag gently.
    csp_coverage = _csp_coverage_ratio(assets)
    pillar_penalties: dict[str, float] = {pid: 0.0 for pid, _, _ in PILLAR_DEFINITIONS}
    pillar_info_penalties: dict[str, float] = {pid: 0.0 for pid, _, _ in PILLAR_DEFINITIONS}

    for check_id, group in by_check_id.items():
        pillar_id = CHECK_TO_PILLAR.get(check_id, "app_cors_content")
        pts, is_info = _check_penalty_for_group(check_id, group, csp_coverage=csp_coverage)
        if is_info:
            pillar_info_penalties[pillar_id] += pts
        else:
            pillar_penalties[pillar_id] += pts

    pillar_scores: list[PillarScore] = []
    total_score = 0.0
    for pid, name, max_score in PILLAR_DEFINITIONS:
        capped_info = min(pillar_info_penalties[pid], PILLAR_MAX_INFO_PENALTY[pid])
        raw_score = max(0.0, max_score - pillar_penalties[pid] - capped_info)
        score_val = round(raw_score, 1)
        pct = round((score_val / max_score) * 100.0, 1) if max_score > 0 else 0.0
        pillar_scores.append(
            PillarScore(
                id=pid,
                name=name,
                score=score_val,
                max_score=max_score,
                percentage=pct,
                status=_pillar_status(pct),  # type: ignore[arg-type]
            )
        )
        total_score += score_val

    security_score = round(max(0.0, min(100.0, total_score)), 1)
    grounding_rate = round(verified_triaged / total_triaged, 4) if total_triaged > 0 else 1.0
    passed_controls = _build_passed_controls(
        active_findings,
        assets,
        tls_info=tls_info,
        dns_posture=dns_posture,
        redirect_graph=redirect_graph,
        prompt_injections=prompt_injections,
        deep_intel=deep_intel,
    )

    return ScanSummary(
        security_score=security_score,
        grade=score_to_grade(security_score),
        total_findings=sum(counts.values()),
        unique_issue_types=len(by_check_id),
        severity_counts=counts,
        assets_discovered=len(assets),
        requests_sent=requests_sent,
        blocked_out_of_scope=blocked_out_of_scope,
        prompt_injections_neutralized=len(prompt_injections),
        ai_grounding_rate=grounding_rate,
        compliance_frameworks={
            "owasp_top10_2025": owasp_counts,
            "iso27001_2022": iso_counts,
            "nist_csf_2": nist_counts,
        },
        passed_controls=passed_controls,
        pillar_scores=pillar_scores,
        executive_summary=executive_summary,
    )
