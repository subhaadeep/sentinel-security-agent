"""Bounded AI Triage orchestrator & executive summary generator."""

from __future__ import annotations

import asyncio

from sentinel.config import Settings, get_settings
from sentinel.models import AuditEvent, Finding, ScanSummary
from sentinel.triage.prompt_guard import PromptGuard
from sentinel.triage.providers import call_llm_provider
from sentinel.triage.validator import validate_triage_output


class TriageEngine:
    """Runs bounded, evidence-grounded AI triage across normalized deterministic findings."""

    def __init__(self, settings: Settings | None = None, prompt_guard: PromptGuard | None = None) -> None:
        self.settings = settings or get_settings()
        self.guard = prompt_guard or PromptGuard()

    async def triage_findings(
        self,
        findings: list[Finding],
        *,
        provider_override: str | None = None,
        max_concurrency: int = 4,
    ) -> tuple[list[Finding], list[AuditEvent], str, str]:
        """Enrich each finding with validated AITriageAnnotation while keeping evidence immutable."""
        if provider_override:
            override_settings = self.settings.model_copy(update={"llm_provider": provider_override})
            provider, model = override_settings.resolve_active_llm_provider()
        else:
            provider, model = self.settings.resolve_active_llm_provider()

        audit_events: list[AuditEvent] = []
        sem = asyncio.Semaphore(max_concurrency)
        used_providers: set[str] = set()
        used_models: set[str] = set()

        async def _process_one(finding: Finding) -> None:
            async with sem:
                sanitized_ev = self.guard.sanitize_evidence_for_llm(finding.evidence)
                raw_out, latency_ms, eff_provider, eff_model = await call_llm_provider(
                    self.settings, provider, model, finding, sanitized_ev
                )
                used_providers.add(eff_provider)
                used_models.add(eff_model)
                annotation = validate_triage_output(
                    finding,
                    raw_out,
                    provider=eff_provider,
                    model=eff_model,
                    latency_ms=latency_ms,
                )
                finding.ai_triage = annotation
                if not annotation.grounding_verified:
                    audit_events.append(
                        AuditEvent(
                            stage="validate",
                            event_type="ai_output_flagged",
                            message=f"AI triage for {finding.finding_id} flagged by grounding validator.",
                            details={"finding_id": finding.finding_id, "issues": annotation.grounding_issues},
                        )
                    )

        await asyncio.gather(*(_process_one(f) for f in findings))

        final_provider = next(iter(used_providers)) if used_providers else provider
        final_model = next(iter(used_models)) if used_models else model
        grounded_count = sum(1 for f in findings if f.ai_triage and f.ai_triage.grounding_verified)

        audit_events.append(
            AuditEvent(
                stage="ai_triage",
                event_type="triage_completed",
                message=(
                    f"Triaged {len(findings)} findings using {final_provider} ({final_model}); "
                    f"{grounded_count}/{len(findings)} verified evidence-grounded."
                ),
                details={
                    "provider": final_provider,
                    "model": final_model,
                    "total_findings": len(findings),
                    "grounded_count": grounded_count,
                },
            )
        )
        return findings, audit_events, final_provider, final_model

    def synthesize_executive_summary(
        self,
        target_url: str,
        findings: list[Finding],
        summary: ScanSummary,
    ) -> str:
        """Build a transparent, evidence-grounded executive summary avoiding over-claims."""
        sev = summary.severity_counts
        high_plus = sev.get("critical", 0) + sev.get("high", 0)
        med = sev.get("medium", 0)
        low = sev.get("low", 0)
        info = sev.get("info", 0)

        unique_types = summary.unique_issue_types or len({f.check_id for f in findings})
        passed_names = [c.title for c in summary.passed_controls[:6]]
        if summary.passed_controls:
            more = len(summary.passed_controls) - len(passed_names)
            more_suffix = f", and {more} more" if more > 0 else ""
            verified_clause = (
                f" Verified Protections ({len(summary.passed_controls)} passing): "
                f"{', '.join(passed_names)}{more_suffix}."
            )
        else:
            verified_clause = ""

        # Deduplicate top priorities by check_id so repeated page findings do not crowd out distinct risks.
        seen_checks: set[str] = set()
        top_titles: list[str] = []
        for f in findings:
            if f.check_id in seen_checks or f.check_id == "AI-SEC-001":
                continue
            seen_checks.add(f.check_id)
            top_titles.append(f"{f.title} ({f.severity.value.upper()})")
            if len(top_titles) >= 3:
                break

        top_clause = (
            f" Top priorities: {'; '.join(top_titles)}."
            if top_titles
            else " No passive security misconfigurations were observed across the scanned scope."
        )

        pillar_clause = ""
        if summary.pillar_scores:
            strongest = max(summary.pillar_scores, key=lambda p: p.percentage)
            weakest = min(summary.pillar_scores, key=lambda p: p.percentage)
            pillar_clause = (
                f" Strongest pillar: {strongest.name} ({strongest.score}/{strongest.max_score}); "
                f"lowest pillar: {weakest.name} ({weakest.score}/{weakest.max_score})."
            )

        pi_clause = (
            f" PromptGuard detected and neutralized {summary.prompt_injections_neutralized} adversarial "
            "prompt-injection payload(s) embedded in target responses without altering scope or severity."
            if summary.prompt_injections_neutralized > 0
            else ""
        )

        return (
            f"Sentinel completed a constrained, non-destructive passive assessment of {target_url} across "
            f"{summary.assets_discovered} in-scope asset(s) ({summary.requests_sent} bounded requests, "
            f"{summary.blocked_out_of_scope} out-of-scope URL(s) blocked). "
            f"Overall 5-pillar passive posture score is {summary.security_score}/100 (Grade {summary.grade}), "
            f"reflecting {unique_types} unique issue type(s) across {summary.total_findings} total page "
            f"instance(s) ({high_plus} Critical/High, {med} Medium, {low} Low, {info} Info)."
            f"{pillar_clause}{verified_clause}{top_clause}{pi_clause} "
            "Note: This assessment evaluates passive HTTP/TLS/header/cookie/DOM configurations and is not a "
            "claim of comprehensive security assurance; human review is required before remediation."
        )
