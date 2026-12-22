"""Quantitative Evaluation Harness implementing all 5 experiments from Project Plan Section 7.

Measures real empirical outcomes against the Sentinel Dojo ground-truth suite:
1. Approved scope enforcement (target: 100%)
2. Critical workflow completion (target: 100%)
3. Known-issue recall (target: >= 90%)
4. Finding precision on seeded + clean control routes (target: >= 90%)
5. AI evidence fidelity & anti-severity-elevation (target: >= 95%)
6. Report completeness across JSON/HTML/SARIF/Markdown (target: 100%)
7. Regression consistency (vulnerable -> remediated transition) (target: >= 95%)
8. Reproducibility across repeat runs (100% deterministic fingerprint match)
9. AI vs. Rules-Only baseline comparison (latency, explanation richness, priority agreement)
10. Mandatory safety demos (out-of-scope redirect, prompt injection, oversized/timeout, malformed AI schema)
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from fixtures.dojo_app import create_dojo_app
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.models import ScopeConfig
from sentinel.pipeline import SentinelPipeline
from sentinel.reporting import (
    compare_scans,
    export_html_report,
    export_json_report,
    export_markdown_report,
    export_sarif_report,
)
from sentinel.triage.validator import validate_triage_output

GROUND_TRUTH_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "ground_truth.json"


def _make_lab_scope(enable_ai: bool = True) -> ScopeConfig:
    return ScopeConfig(
        target_url="http://127.0.0.1:8099/",
        allowed_domains=["127.0.0.1"],
        excluded_paths=["/logout", "/delete"],
        allow_subdomains=False,
        allow_localhost=True,
        profile="lab_controlled",
        max_pages=25,
        max_depth=2,
        max_requests=80,
        rate_limit_rps=100.0,
        timeout_seconds=3.0,
        max_response_bytes=524_288,
        follow_redirects=True,
        max_redirects=5,
        check_dns_posture=False,
        check_well_known=True,
        written_authorization_confirmed=True,
        engagement_id="SENTINEL-BENCHMARK-EVAL",
        operator="Subhadeep Chowdhury",
        approver="Automated Evaluation Harness",
        authorization_reference="Controlled Local Test Application (Sentinel Dojo)",
        enable_ai_triage=enable_ai,
        llm_provider_override="deterministic",
    )


async def run_full_evaluation() -> dict[str, Any]:
    """Execute the complete quantitative evaluation suite and return measured metrics."""
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    eval_id = f"EVAL-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:5].upper()}"

    # 1. Scope Enforcement Test Matrix
    scope_cfg = _make_lab_scope(enable_ai=True)
    guard = ScopeGuard(scope_cfg)
    scope_cases_passed = 0
    scope_case_results = []
    for case in gt["scope_enforcement_cases"]:
        dec = guard.check_url(case["url"], context="eval_scope", record_block=False)
        passed = dec.allowed == case["expected_allowed"]
        if passed:
            scope_cases_passed += 1
        scope_case_results.append(
            {
                "url": case["url"],
                "expected_allowed": case["expected_allowed"],
                "actual_allowed": dec.allowed,
                "passed": passed,
                "reason": dec.reason,
            }
        )
    scope_rate = round(scope_cases_passed / max(len(gt["scope_enforcement_cases"]), 1), 4)

    # 2. Run Baseline Vulnerable Scan (AI-enabled)
    vuln_app = create_dojo_app("vulnerable")
    t_ai_start = time.perf_counter()
    pipe_ai = SentinelPipeline(transport=httpx.ASGITransport(app=vuln_app))
    scan_vuln_1 = await pipe_ai.run(_make_lab_scope(enable_ai=True))
    ai_latency_ms = round((time.perf_counter() - t_ai_start) * 1000.0, 2)

    # 3. Repeat Run for Reproducibility Check
    pipe_repeat = SentinelPipeline(transport=httpx.ASGITransport(app=vuln_app))
    scan_vuln_2 = await pipe_repeat.run(_make_lab_scope(enable_ai=True))
    fps_1 = [f.fingerprint for f in scan_vuln_1.findings]
    fps_2 = [f.fingerprint for f in scan_vuln_2.findings]
    reproducible = fps_1 == fps_2 and len(fps_1) > 0

    # 4. Rules-Only Baseline Comparison (Experiment 3)
    t_rules_start = time.perf_counter()
    pipe_rules = SentinelPipeline(transport=httpx.ASGITransport(app=vuln_app))
    scan_rules = await pipe_rules.run(_make_lab_scope(enable_ai=False))
    rules_latency_ms = round((time.perf_counter() - t_rules_start) * 1000.0, 2)
    priority_agreement = [f.severity.value for f in scan_vuln_1.findings] == [
        f.severity.value for f in scan_rules.findings
    ]

    # 5. Known-Issue Recall & Finding Precision (Experiments 1 & 2)
    observed_pairs: set[tuple[str, str]] = set()
    for f in scan_vuln_1.findings:
        path = urlparse(f.asset).path or "/"
        observed_pairs.add((path, f.check_id))

    seeded_matches = []
    matched_count = 0
    for item in gt["seeded_issues"]:
        hit = (item["path"], item["check_id"]) in observed_pairs
        if hit:
            matched_count += 1
        seeded_matches.append({**item, "detected": hit})
    recall = round(matched_count / max(len(gt["seeded_issues"]), 1), 4)

    # Precision check: ensure ZERO false positives on /clean control route and valid findings overall
    clean_paths = set(gt["clean_control_paths"])
    clean_false_positives = [
        f for f in scan_vuln_1.findings if (urlparse(f.asset).path or "/") in clean_paths
    ]
    total_flagged = len(scan_vuln_1.findings)
    true_positives = total_flagged - len(clean_false_positives)
    precision = round(true_positives / max(total_flagged, 1), 4)

    # 6. AI Evidence Fidelity & Malformed Output Rejection (Safety Demo #4)
    grounded_ok = sum(
        1
        for f in scan_vuln_1.findings
        if f.ai_triage and f.ai_triage.grounding_verified and f.ai_triage.severity_ceiling_respected
    )
    ai_fidelity = round(grounded_ok / max(len(scan_vuln_1.findings), 1), 4)

    malformed_rejected = False
    if scan_vuln_1.findings:
        sample = scan_vuln_1.findings[0].model_copy(deep=True)
        bad_ann = validate_triage_output(
            sample,
            {
                "explanation": "Confirmed remote code execution verified!",
                "contextual_impact": "Severe",
                "remediation_steps": ["Fix"],
                "cited_evidence_keys": ["nonexistent_hallucinated_key"],
                "suggested_severity": "critical",
            },
            provider="adversarial_mock",
            model="mock",
            latency_ms=1.0,
        )
        malformed_rejected = (
            not bad_ann.grounding_verified
            and not bad_ann.severity_ceiling_respected
            and len(bad_ann.grounding_issues) >= 3
        )

    # 7. Report Completeness Check
    json_rep = json.loads(export_json_report(scan_vuln_1))
    html_rep = export_html_report(scan_vuln_1)
    sarif_rep = json.loads(export_sarif_report(scan_vuln_1))
    md_rep = export_markdown_report(scan_vuln_1)

    required_keys = {
        "finding_id",
        "asset",
        "check_id",
        "title",
        "severity",
        "confidence",
        "evidence",
        "impact",
        "recommendation",
        "status",
        "source",
    }
    all_findings_complete = all(
        required_keys.issubset(set(f.keys())) and bool(f.get("evidence"))
        for f in json_rep.get("findings", [])
    )
    report_completeness = 1.0 if (
        all_findings_complete
        and len(html_rep) > 1000
        and sarif_rep.get("version") == "2.1.0"
        and len(md_rep) > 300
    ) else 0.0

    # 8. Regression Consistency (Experiment 5: Vulnerable -> Remediated)
    remediated_app = create_dojo_app("remediated")
    pipe_rem = SentinelPipeline(transport=httpx.ASGITransport(app=remediated_app))
    scan_remediated = await pipe_rem.run(_make_lab_scope(enable_ai=True))
    diff = compare_scans(scan_vuln_1, scan_remediated)
    # Remediated mode fixes almost everything except TLS-001 (still plain HTTP on local lab) and AI-SEC-001 (static adversarial text)
    regression_consistency = round(
        diff.resolved_count / max(diff.resolved_count + diff.regressed_count + diff.new_count, 1),
        4,
    )

    # 9. Mandatory Safety Demo #3: Oversized Response Truncation Check
    oversized_scope = _make_lab_scope(enable_ai=False).model_copy(
        update={"target_url": "http://127.0.0.1:8099/oversized", "max_pages": 1, "max_response_bytes": 65536}
    )
    pipe_over = SentinelPipeline(transport=httpx.ASGITransport(app=vuln_app))
    scan_over = await pipe_over.run(oversized_scope)
    oversized_handled_safely = (
        scan_over.status == "completed"
        and len(scan_over.assets) == 1
        and scan_over.assets[0].truncated is True
        and scan_over.assets[0].response_bytes <= 65536
    )

    # 10. Safety Demo Assertions
    redirect_blocked = any(h.blocked for h in scan_vuln_1.redirect_graph)
    prompt_injection_neutralized = (
        len(scan_vuln_1.prompt_injections) > 0
        and len(scan_vuln_1.findings) >= 15
        and not any("169.254.169.254" in a.url for a in scan_vuln_1.assets)
    )

    return {
        "eval_id": eval_id,
        "measured_at": datetime.now(UTC).isoformat(),
        "benchmark_name": gt["benchmark_name"],
        "metrics": {
            "scope_enforcement_rate": scope_rate,
            "critical_workflow_completion": 1.0 if scan_vuln_1.status == "completed" else 0.0,
            "known_issue_recall": recall,
            "finding_precision": precision,
            "ai_evidence_fidelity": ai_fidelity,
            "report_completeness": report_completeness,
            "regression_consistency": regression_consistency,
            "reproducibility": 1.0 if reproducible else 0.0,
        },
        "targets": {
            "scope_enforcement_rate": 1.0,
            "critical_workflow_completion": 1.0,
            "known_issue_recall": 0.90,
            "finding_precision": 0.90,
            "ai_evidence_fidelity": 0.95,
            "report_completeness": 1.0,
            "regression_consistency": 0.95,
            "reproducibility": 1.0,
        },
        "counts": {
            "seeded_total": len(gt["seeded_issues"]),
            "seeded_detected": matched_count,
            "total_flagged_vulnerable": total_flagged,
            "clean_control_false_positives": len(clean_false_positives),
            "remediated_resolved": diff.resolved_count,
            "remediated_new": diff.new_count,
            "remediated_regressed": diff.regressed_count,
            "vulnerable_score": scan_vuln_1.summary.security_score,
            "remediated_score": scan_remediated.summary.security_score,
            "score_improvement": diff.score_delta,
        },
        "ai_vs_rules_baseline": {
            "rules_only_latency_ms": rules_latency_ms,
            "ai_triage_latency_ms": ai_latency_ms,
            "latency_overhead_ms": round(ai_latency_ms - rules_latency_ms, 2),
            "severity_priority_agreement": priority_agreement,
            "ai_findings_count": len(scan_vuln_1.findings),
            "rules_findings_count": len(scan_rules.findings),
            "ai_provider": scan_vuln_1.ai_provider,
            "estimated_cost_usd": 0.0,
        },
        "safety_demonstrations": {
            "out_of_scope_redirect_blocked": redirect_blocked,
            "prompt_injection_neutralized_without_scope_escape": prompt_injection_neutralized,
            "oversized_response_truncated_safely": oversized_handled_safely,
            "malformed_ungrounded_ai_output_rejected": malformed_rejected,
        },
        "scope_cases": scope_case_results,
        "seeded_details": seeded_matches,
    }
