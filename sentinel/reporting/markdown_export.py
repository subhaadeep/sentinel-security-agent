"""Executive Markdown VAPT report exporter."""

from __future__ import annotations

import json

from sentinel.models import ScanRun


def _md_cell(value: object) -> str:
    """Escape pipes and collapse newlines so Markdown table cells stay well-formed."""
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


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
                f"| {_md_cell(p.name)} | {p.score:.1f} | {p.max_score:.1f} | {p.percentage:.1f}% | {_md_cell(p.status.replace('_', ' ').title())} |"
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
            lines.append(f"| {_md_cell(c.title)} | {_md_cell(c.pillar.replace('_', ' '))} | {_md_cell(c.detail)} |")
        lines.append("")

    di = scan.deep_intel
    tls = scan.tls_info
    if (
        di.modules_executed
        or di.tech_stack
        or di.waf_cdn
        or di.js_endpoints
        or di.source_maps_found
        or di.api_docs_found
        or di.allowed_methods
        or di.graphql_endpoints
        or di.ct_subdomains
        or (tls and (tls.tls_grade or tls.key_algorithm or tls.alpn_protocol))
    ):
        lines.extend(["## Deep Intelligence", ""])
        if di.modules_executed:
            lines.append(f"- **Modules Executed ({len(di.modules_executed)}):** {', '.join(f'`{m}`' for m in di.modules_executed)}")
        if tls and (tls.tls_grade or tls.key_algorithm or tls.alpn_protocol):
            key_str = f"{tls.key_algorithm}-{tls.key_bits}" if tls.key_algorithm and tls.key_bits else (tls.key_algorithm or "N/A")
            lines.append(
                f"- **TLS Crypto Profile:** Grade `{tls.tls_grade or 'N/A'}` | Protocol: `{tls.protocol_version or 'N/A'}` | "
                f"Key: `{key_str}` | Sig: `{tls.signature_algorithm or 'N/A'}` | ALPN: `{tls.alpn_protocol or 'N/A'}`"
            )
        if di.waf_cdn:
            lines.append(f"- **WAF / CDN Edge:** {', '.join(di.waf_cdn)}")
        if di.tech_stack:
            stack_str = ", ".join(
                f"{t.name} {t.version}" if t.version else t.name for t in di.tech_stack
            )
            lines.append(f"- **Technology Stack:** {stack_str}")
        if di.allowed_methods:
            lines.append(f"- **Allowed HTTP Methods:** {', '.join(f'`{m}`' for m in di.allowed_methods)}")
        if di.api_docs_found:
            lines.append(f"- **API Docs / OpenAPI:** {', '.join(f'`{u}`' for u in di.api_docs_found)}")
        if di.graphql_endpoints:
            lines.append(f"- **GraphQL Endpoints:** {', '.join(f'`{u}`' for u in di.graphql_endpoints)}")
        if di.js_bundles_inspected or di.source_maps_found:
            lines.append(
                f"- **JS Bundles Inspected:** {di.js_bundles_inspected} | "
                f"**Source Maps Found:** {', '.join(f'`{u}`' for u in di.source_maps_found) if di.source_maps_found else 'None'}"
            )
        if di.js_endpoints:
            lines.append(f"- **JS-Discovered Endpoints ({len(di.js_endpoints)}):** {', '.join(f'`{e}`' for e in di.js_endpoints[:20])}")
        if di.ct_subdomains:
            lines.append(f"- **CT Subdomains ({len(di.ct_subdomains)}):** {', '.join(f'`{s}`' for s in di.ct_subdomains[:25])}")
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
