"""Retest comparison engine identifying resolved, new, persistent, regressed, and improved findings."""

from __future__ import annotations

from sentinel.models import SEVERITY_ORDER, ReviewStatus, ScanDiff, ScanDiffItem, ScanRun


def compare_scans(baseline: ScanRun, retest: ScanRun) -> ScanDiff:
    """Compare two scans by deterministic finding fingerprint."""
    base_map = {
        f.fingerprint: f
        for f in baseline.findings
        if f.status != ReviewStatus.FALSE_POSITIVE
    }
    retest_map = {
        f.fingerprint: f
        for f in retest.findings
        if f.status != ReviewStatus.FALSE_POSITIVE
    }

    items: list[ScanDiffItem] = []
    resolved = new = persistent = regressed = improved = 0

    for fp, bf in base_map.items():
        if fp not in retest_map:
            resolved += 1
            items.append(
                ScanDiffItem(
                    status="resolved",
                    fingerprint=fp,
                    check_id=bf.check_id,
                    title=bf.title,
                    asset=bf.asset,
                    baseline_severity=bf.severity.value,
                    retest_severity=None,
                    baseline_finding_id=bf.finding_id,
                )
            )
        else:
            rf = retest_map[fp]
            b_rank = SEVERITY_ORDER[bf.severity]
            r_rank = SEVERITY_ORDER[rf.severity]
            if r_rank > b_rank:
                regressed += 1
                state = "regressed"
            elif r_rank < b_rank:
                improved += 1
                state = "improved"
            else:
                persistent += 1
                state = "persistent"
            items.append(
                ScanDiffItem(
                    status=state,
                    fingerprint=fp,
                    check_id=rf.check_id,
                    title=rf.title,
                    asset=rf.asset,
                    baseline_severity=bf.severity.value,
                    retest_severity=rf.severity.value,
                    baseline_finding_id=bf.finding_id,
                    retest_finding_id=rf.finding_id,
                )
            )

    for fp, rf in retest_map.items():
        if fp not in base_map:
            new += 1
            items.append(
                ScanDiffItem(
                    status="new",
                    fingerprint=fp,
                    check_id=rf.check_id,
                    title=rf.title,
                    asset=rf.asset,
                    baseline_severity=None,
                    retest_severity=rf.severity.value,
                    retest_finding_id=rf.finding_id,
                )
            )

    order = {"resolved": 0, "improved": 1, "regressed": 2, "new": 3, "persistent": 4}
    items.sort(key=lambda x: (order.get(x.status, 9), x.check_id, x.asset))

    return ScanDiff(
        baseline_scan_id=baseline.scan_id,
        retest_scan_id=retest.scan_id,
        baseline_target=baseline.scope.target_url,
        retest_target=retest.scope.target_url,
        baseline_score=baseline.summary.security_score,
        retest_score=retest.summary.security_score,
        score_delta=round(retest.summary.security_score - baseline.summary.security_score, 1),
        resolved_count=resolved,
        new_count=new,
        persistent_count=persistent,
        regressed_count=regressed,
        improved_count=improved,
        items=items,
    )
