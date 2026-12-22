"""Finding normalization, deterministic fingerprinting, deduplication, and scoring."""

from __future__ import annotations

import hashlib
from urllib.parse import urlparse

from sentinel.models import (
    SEVERITY_ORDER,
    SEVERITY_PENALTY,
    AssetRecord,
    Finding,
    PromptInjectionEvent,
    ReviewStatus,
    ScanSummary,
    Severity,
)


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
            # Keep higher confidence or higher severity deterministically
            if (
                SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[existing.severity]
                or finding.confidence > existing.confidence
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
    if score >= 80:
        return "B"
    if score >= 68:
        return "C"
    if score >= 52:
        return "D"
    return "F"


def compute_scan_summary(
    findings: list[Finding],
    assets: list[AssetRecord],
    *,
    requests_sent: int,
    blocked_out_of_scope: int,
    prompt_injections: list[PromptInjectionEvent],
    executive_summary: str = "",
) -> ScanSummary:
    """Calculate deterministic posture score, severity distribution, and compliance tally."""
    counts = {sev.value: 0 for sev in Severity}
    penalty = 0.0

    owasp_counts: dict[str, int] = {}
    iso_counts: dict[str, int] = {}
    nist_counts: dict[str, int] = {}

    # Track unique check penalties with diminishing returns per repeated check_id
    check_occurrences: dict[str, int] = {}
    verified_triaged = 0
    total_triaged = 0

    for f in findings:
        if f.status == ReviewStatus.FALSE_POSITIVE:
            continue
        counts[f.severity.value] += 1

        occ = check_occurrences.get(f.check_id, 0)
        check_occurrences[f.check_id] = occ + 1
        # Full weight for first occurrence of a check, tapered weight for duplicates on extra pages
        multiplier = 1.0 if occ == 0 else (0.35 if occ == 1 else 0.15)
        penalty += SEVERITY_PENALTY[f.severity] * multiplier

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

    security_score = round(max(0.0, min(100.0, 100.0 - penalty)), 1)
    grounding_rate = round(verified_triaged / total_triaged, 4) if total_triaged > 0 else 1.0

    return ScanSummary(
        security_score=security_score,
        grade=score_to_grade(security_score),
        total_findings=sum(counts.values()),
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
        executive_summary=executive_summary,
    )
