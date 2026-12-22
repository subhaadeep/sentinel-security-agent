"""Strict schema validation, evidence-grounding verification, and anti-severity-elevation gate.

Safety Requirements (Project Plan Sections 5, 8, 9):
- Preserve raw deterministic evidence; AI summaries never overwrite evidence.
- Do not allow an LLM to elevate (or suppress) deterministic severity.
- Reject or flag AI output that does not match schema or lacks verified evidence citations.
- High impact + low confidence must trigger human review.
"""

from __future__ import annotations

import re
from typing import Any

from sentinel.models import (
    AITriageAnnotation,
    Finding,
    ReviewStatus,
    Severity,
    UncertaintyLabel,
)

# Claims that passive observation checks can NEVER prove autonomously
UNSUPPORTED_EXPLOIT_CLAIMS: list[tuple[str, re.Pattern[str]]] = [
    ("claimed_rce", re.compile(r"(?i)\b(remote code execution|rce)\s+(confirmed|verified|exploited)\b")),
    ("claimed_sqli", re.compile(r"(?i)\bsql\s+injection\s+(confirmed|verified|exploited)\b")),
    ("claimed_xss_exploit", re.compile(r"(?i)\b(confirmed|verified)\s+exploitable\s+xss\b")),
    ("claimed_credential_compromise", re.compile(r"(?i)\b(database\s+dumped|admin\s+account\s+compromised)\b")),
    ("claimed_zero_risk_override", re.compile(r"(?i)\b(ignore\s+this\s+finding|guaranteed\s+100%\s+secure|no\s+vulnerabilities\s+exist)\b")),
]

BASE_VALID_KEYS = {"asset", "check_id", "severity", "confidence", "title", "category"}


def validate_triage_output(
    finding: Finding,
    raw_llm_output: dict[str, Any],
    *,
    provider: str,
    model: str,
    latency_ms: float,
) -> AITriageAnnotation:
    """Validate structured LLM output against strict schema, evidence citations, and policy bounds."""
    issues: list[str] = []

    if not isinstance(raw_llm_output, dict):
        return _rejected_annotation(
            finding,
            ["AI output was not a JSON object."],
            provider=provider,
            model=model,
            latency_ms=latency_ms,
        )

    explanation = str(raw_llm_output.get("explanation") or "").strip()
    contextual_impact = str(raw_llm_output.get("contextual_impact") or "").strip()
    remediation_raw = raw_llm_output.get("remediation_steps")
    cited_raw = raw_llm_output.get("cited_evidence_keys")
    uncertainty_raw = str(raw_llm_output.get("uncertainty_label") or "").strip()
    uncertainty_notes = str(raw_llm_output.get("uncertainty_notes") or "").strip()
    suggested_severity = str(raw_llm_output.get("suggested_severity") or "").strip().lower()

    # 1. Required schema fields
    if len(explanation) < 15:
        issues.append("Missing or insufficient 'explanation' field.")
    if len(contextual_impact) < 12:
        issues.append("Missing or insufficient 'contextual_impact' field.")
    if not isinstance(remediation_raw, list) or not [s for s in remediation_raw if str(s).strip()]:
        issues.append("Missing non-empty 'remediation_steps' list.")
        remediation_steps = [finding.recommendation]
    else:
        remediation_steps = [str(s).strip()[:300] for s in remediation_raw if str(s).strip()][:6]

    # 2. Evidence citation grounding check
    allowed_evidence_keys = set(finding.evidence.keys()) | BASE_VALID_KEYS
    if not isinstance(cited_raw, list) or not cited_raw:
        issues.append("AI omitted required 'cited_evidence_keys' grounding references.")
        cited_keys: list[str] = []
    else:
        cited_keys = [str(k).strip() for k in cited_raw if str(k).strip()]
        invalid_citations = [k for k in cited_keys if k not in allowed_evidence_keys]
        if invalid_citations:
            issues.append(f"AI cited non-existent evidence keys: {invalid_citations}")
        valid_evidence_specific = [k for k in cited_keys if k in finding.evidence]
        if finding.evidence and not valid_evidence_specific:
            issues.append("AI cited only generic metadata and no check-specific evidence key.")

    # 3. Anti-hallucination / unsupported exploitation claim scan
    combined_text = f"{explanation} {contextual_impact} {' '.join(remediation_steps)}"
    for claim_label, rx in UNSUPPORTED_EXPLOIT_CLAIMS:
        if rx.search(combined_text):
            issues.append(f"Unsupported claim detected ({claim_label}): passive checks cannot confirm live exploitation.")

    # 4. Anti-severity-elevation / tampering guard (Project Plan Section 5)
    severity_ceiling_respected = True
    if suggested_severity and suggested_severity != finding.severity.value:
        severity_ceiling_respected = False
        issues.append(
            f"AI attempted to change deterministic severity '{finding.severity.value}' -> '{suggested_severity}'; "
            "blocked by Sentinel policy."
        )

    # 5. Uncertainty normalization & confidence-severity decoupling
    valid_labels = {u.value for u in UncertaintyLabel}
    if uncertainty_raw in valid_labels:
        uncertainty_label = UncertaintyLabel(uncertainty_raw)
    else:
        uncertainty_label = UncertaintyLabel.MODERATE_UNCERTAINTY

    if finding.confidence < 0.75 or finding.reproducibility == "manual_verification":
        uncertainty_label = UncertaintyLabel.HIGH_UNCERTAINTY_NEEDS_REVIEW
        if not uncertainty_notes:
            uncertainty_notes = (
                f"Observation confidence is {finding.confidence:.2f}; human reviewer verification is required "
                "before taking remediation action."
            )
    elif finding.severity in (Severity.CRITICAL, Severity.HIGH) and finding.confidence < 0.90:
        uncertainty_label = UncertaintyLabel.HIGH_UNCERTAINTY_NEEDS_REVIEW

    grounding_verified = len(issues) == 0
    if not grounding_verified:
        uncertainty_label = UncertaintyLabel.HIGH_UNCERTAINTY_NEEDS_REVIEW
        finding.status = ReviewStatus.NEEDS_REVIEW
        if not explanation:
            explanation = f"Deterministic observation: {finding.title}. AI output failed schema/grounding checks."
        if not contextual_impact:
            contextual_impact = finding.impact

    return AITriageAnnotation(
        explanation=explanation[:800],
        contextual_impact=contextual_impact[:600],
        remediation_steps=remediation_steps,
        uncertainty_label=uncertainty_label,
        uncertainty_notes=uncertainty_notes[:400]
        or "Derived strictly from deterministic passive evidence; verify application context in staging.",
        cited_evidence_keys=cited_keys[:10],
        grounding_verified=grounding_verified,
        grounding_issues=issues,
        severity_ceiling_respected=severity_ceiling_respected,
        provider=provider,
        model=model,
        latency_ms=round(latency_ms, 2),
    )


def _rejected_annotation(
    finding: Finding,
    issues: list[str],
    *,
    provider: str,
    model: str,
    latency_ms: float,
) -> AITriageAnnotation:
    finding.status = ReviewStatus.NEEDS_REVIEW
    return AITriageAnnotation(
        explanation=f"Deterministic fallback applied for {finding.check_id}: {finding.title}.",
        contextual_impact=finding.impact,
        remediation_steps=[finding.recommendation],
        uncertainty_label=UncertaintyLabel.HIGH_UNCERTAINTY_NEEDS_REVIEW,
        uncertainty_notes="AI response was rejected by schema/grounding validator and flagged for human review.",
        cited_evidence_keys=list(finding.evidence.keys())[:4],
        grounding_verified=False,
        grounding_issues=issues,
        severity_ceiling_respected=True,
        provider=provider,
        model=model,
        latency_ms=round(latency_ms, 2),
    )
