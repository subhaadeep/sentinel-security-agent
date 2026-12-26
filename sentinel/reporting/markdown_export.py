"""Executive Markdown VAPT report exporter."""

from __future__ import annotations

import json

from sentinel.models import ScanRun


def export_markdown_report(scan: ScanRun) -> str:
    sev = scan.summary.severity_counts
    lines: list[str] = [
        "# Sentinel Website Security Assessment Report",
        "",
        f"> **Target:** `{scan.scope.target_url}`  ",
        f"> **Scan ID:** `{scan.scan_id}` | **Engagement:** `{scan.scope.engagement_id}`  ",
        f"> **Operator:** {scan.scope.operator} | **Approver:** {scan.scope.approver}  ",
        f"> **Posture Score:** **{scan.summary.security_score}/100 (Grade {scan.summary.grade})**  ",
        f"> **AI Triage Engine:** `{scan.ai_provider}` (`{scan.ai_model}`) | **Evidence Fidelity:** `{scan.summary.ai_grounding_rate * 100:.1f}%`",
        "",
        "## Executive Summary",
        "",
        scan.summary.executive_summary,
        "",
        "## Metrics Overview",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Assets Discovered | {scan.summary.assets_discovered} |",
        f"| Unique Issue Types / Total Instances | {scan.summary.unique_issue_types} / {scan.summary.total_findings} |",
        f"| Bounded Requests Sent | {scan.summary.requests_sent} / {scan.scope.max_requests} |",
        f"| Out-of-Scope URLs Blocked | {scan.summary.blocked_out_of_scope} |",
        f"| Prompt Injections Neutralized | {scan.summary.prompt_injections_neutralized} |",
        f"| Critical / High / Medium / Low / Info | {sev.get('critical', 0)} / {sev.get('high', 0)} / {sev.get('medium', 0)} / {sev.get('low', 0)} / {sev.get('info', 0)} |",
        "",
    ]

    if scan.summary.pillar_scores:
        lines.extend(
            [
                "## 5-Pillar Scorecard",
                "",
                "| Pillar | Score | Max | % | Status |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for p in scan.summary.pillar_scores:
            lines.append(
                f"| {p.name} | {p.score:.1f} | {p.max_score:.1f} | {p.percentage:.1f}% | {p.status.replace('_', ' ').title()} |"
            )
        lines.append("")

    if scan.summary.passed_controls:
        lines.extend(
            [
                f"## Verified Protections ({len(scan.summary.passed_controls)})",
                "",
                "| Control | Pillar | Detail |",
                "| --- | --- | --- |",
            ]
        )
        for c in scan.summary.passed_controls:
            lines.append(f"| {c.title} | {c.pillar.replace('_', ' ')} | {c.detail} |")
        lines.append("")

    lines.extend(
        [
            "## Findings Inventory",
            "",
        ]
    )

    if not scan.findings:
        lines.append("_No passive misconfigurations observed in scanned scope._")
    else:
        for f in scan.findings:
            lines.extend(
                [
                    f"### {f.finding_id} — {f.title}",
                    f"- **Asset:** `{f.asset}`",
                    f"- **Check ID:** `{f.check_id}` | **Severity:** `{f.severity.value.upper()}` | **Confidence:** `{f.confidence:.2f}` | **Status:** `{f.status.value}`",
                    f"- **Compliance:** {f.compliance.owasp_top10_2025} | {f.compliance.owasp_wstg} | ISO 27001: {', '.join(f.compliance.iso27001_2022)} | NIST CSF 2.0: {', '.join(f.compliance.nist_csf_2)} | {f.compliance.cwe_id}",
                    f"- **Impact:** {f.impact}",
                    f"- **Recommendation:** {f.recommendation}",
                ]
            )
            if f.ai_triage:
                lines.append(f"- **AI Triage Explanation:** {f.ai_triage.explanation}")
                lines.append(
                    f"- **Uncertainty & Grounding:** `{f.ai_triage.uncertainty_label.value}` | Grounding Verified: `{f.ai_triage.grounding_verified}` | Cited Keys: `{', '.join(f.ai_triage.cited_evidence_keys)}`"
                )
            lines.extend(
                [
                    "- **Deterministic Evidence:**",
                    "```json",
                    json.dumps(f.evidence, indent=2),
                    "```",
                    "",
                ]
            )

    lines.extend(
        [
            "## Scope Boundary & Disclaimer",
            "",
            "Sentinel executes constrained, non-destructive passive checks under explicit written authorization. "
            "This report does not constitute a claim of comprehensive security assurance; human verification is required before production changes.",
        ]
    )
    return "\n".join(lines)
