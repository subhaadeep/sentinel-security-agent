"""Seed Sentinel's local database with real Baseline (Vulnerable) + Retest (Remediated) Dojo scans
and a live measured Quantitative Evaluation run so the dashboard opens with real evidence immediately.
"""

from __future__ import annotations

import asyncio

import httpx

from fixtures.dojo_app import create_dojo_app
from sentinel.evaluation import run_full_evaluation
from sentinel.models import ScopeConfig
from sentinel.pipeline import SentinelPipeline
from sentinel.storage import DatabaseManager, ScanRepository


def _scope(mode: str) -> ScopeConfig:
    label = "VULNERABLE" if mode == "vulnerable" else "REMEDIATED"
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
        rate_limit_rps=80.0,
        timeout_seconds=4.0,
        max_response_bytes=524_288,
        follow_redirects=True,
        max_redirects=5,
        check_dns_posture=False,
        check_well_known=True,
        written_authorization_confirmed=True,
        engagement_id=f"SENTINEL-DOJO-{label}",
        operator="Subhadeep Chowdhury",
        approver="Jeet B. Lahiri (Nyutron Labs)",
        authorization_reference=f"Controlled Local Test Target ({mode} mode)",
        enable_ai_triage=True,
    )


async def main() -> None:
    repo = ScanRepository(DatabaseManager())

    # 1. Baseline vulnerable scan
    vuln_pipe = SentinelPipeline(transport=httpx.ASGITransport(app=create_dojo_app("vulnerable")))
    vuln_scan = await vuln_pipe.run(_scope("vulnerable"), scan_id="DOJO-BASELINE-VULN")
    repo.save_scan(vuln_scan)
    print(f"Saved {vuln_scan.scan_id}: Grade {vuln_scan.summary.grade} ({vuln_scan.summary.security_score}/100, {vuln_scan.summary.total_findings} findings)")

    # 2. Remediated retest scan
    rem_pipe = SentinelPipeline(transport=httpx.ASGITransport(app=create_dojo_app("remediated")))
    rem_scan = await rem_pipe.run(_scope("remediated"), scan_id="DOJO-RETEST-FIXED")
    repo.save_scan(rem_scan)
    print(f"Saved {rem_scan.scan_id}: Grade {rem_scan.summary.grade} ({rem_scan.summary.security_score}/100, {rem_scan.summary.total_findings} findings)")

    # 3. Quantitative Evaluation benchmark
    eval_res = await run_full_evaluation()
    repo.save_evaluation(eval_res["eval_id"], eval_res)
    print(f"Saved evaluation {eval_res['eval_id']}: Recall={eval_res['metrics']['known_issue_recall']*100:.1f}%, Precision={eval_res['metrics']['finding_precision']*100:.1f}%")


if __name__ == "__main__":
    asyncio.run(main())
