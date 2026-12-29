"""Repository for persisting scans, reviewer decisions, and evaluation benchmarks."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, desc, select

from sentinel.checks.normalizer import compute_scan_summary
from sentinel.models import AuditEvent, ReviewStatus, ScanRun
from sentinel.storage.database import DatabaseManager, EvaluationRunORM, FindingReviewORM, ScanORM
from sentinel.triage import TriageEngine


class ScanRepository:
    """High-level persistence operations over SQLAlchemy."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def save_scan(self, scan: ScanRun) -> None:
        payload = scan.model_dump_json()
        with self.db.session() as session:
            existing = session.get(ScanORM, scan.scan_id)
            if existing:
                existing.status = scan.status
                existing.security_score = scan.summary.security_score
                existing.grade = scan.summary.grade
                existing.total_findings = scan.summary.total_findings
                existing.assets_discovered = scan.summary.assets_discovered
                existing.prompt_injections_neutralized = scan.summary.prompt_injections_neutralized
                existing.ai_provider = scan.ai_provider
                existing.completed_at = scan.completed_at
                existing.payload_json = payload
            else:
                session.add(
                    ScanORM(
                        scan_id=scan.scan_id,
                        target_url=scan.scope.target_url,
                        engagement_id=scan.scope.engagement_id,
                        operator=scan.scope.operator,
                        status=scan.status,
                        security_score=scan.summary.security_score,
                        grade=scan.summary.grade,
                        total_findings=scan.summary.total_findings,
                        assets_discovered=scan.summary.assets_discovered,
                        prompt_injections_neutralized=scan.summary.prompt_injections_neutralized,
                        ai_provider=scan.ai_provider,
                        created_at=scan.created_at,
                        completed_at=scan.completed_at,
                        payload_json=payload,
                    )
                )
            session.commit()

    def get_scan(self, scan_id: str) -> ScanRun | None:
        with self.db.session() as session:
            row = session.get(ScanORM, scan_id)
            if not row:
                return None
            return ScanRun.model_validate_json(row.payload_json)

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session() as session:
            stmt = select(ScanORM).order_by(desc(ScanORM.created_at)).limit(limit)
            rows = session.scalars(stmt).all()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    data = json.loads(r.payload_json)
                    sev_counts = data.get("summary", {}).get("severity_counts", {})
                except Exception:
                    sev_counts = {}
                out.append(
                    {
                        "scan_id": r.scan_id,
                        "target_url": r.target_url,
                        "engagement_id": r.engagement_id,
                        "operator": r.operator,
                        "status": r.status,
                        "security_score": r.security_score,
                        "grade": r.grade,
                        "total_findings": r.total_findings,
                        "assets_discovered": r.assets_discovered,
                        "prompt_injections_neutralized": r.prompt_injections_neutralized,
                        "ai_provider": r.ai_provider,
                        "severity_counts": sev_counts,
                        "created_at": r.created_at.isoformat() if r.created_at else None,
                        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                    }
                )
            return out

    def delete_scan(self, scan_id: str) -> bool:
        with self.db.session() as session:
            row = session.get(ScanORM, scan_id)
            if not row:
                return False
            session.execute(delete(FindingReviewORM).where(FindingReviewORM.scan_id == scan_id))
            session.delete(row)
            session.commit()
            return True

    def update_finding_review(
        self,
        scan_id: str,
        finding_id: str,
        *,
        status: ReviewStatus,
        reviewer_notes: str,
        reviewed_by: str,
    ) -> ScanRun | None:
        """Apply human-in-the-loop review decision atomically and recompute full scorecard."""
        now = datetime.now(UTC)
        with self.db.session() as session:
            row = session.get(ScanORM, scan_id)
            if not row:
                return None

            scan = ScanRun.model_validate_json(row.payload_json)
            target_finding = None
            for f in scan.findings:
                if f.finding_id == finding_id:
                    target_finding = f
                    break
            if not target_finding:
                return None

            old_status = target_finding.status.value
            target_finding.status = status
            target_finding.reviewer_notes = reviewer_notes.strip()[:1000]
            target_finding.reviewed_by = reviewed_by.strip()[:128] or "Human Reviewer"
            target_finding.reviewed_at = now

            scan.audit_logs.append(
                AuditEvent(
                    stage="human_review",
                    event_type="finding_reviewed",
                    message=f"{target_finding.reviewed_by} changed {finding_id} status: {old_status} -> {status.value}",
                    details={
                        "finding_id": finding_id,
                        "old_status": old_status,
                        "new_status": status.value,
                        "notes_present": bool(target_finding.reviewer_notes),
                    },
                )
            )

            # Recompute summary with ALL optional context fields so passed_controls stay intact
            scan.summary = compute_scan_summary(
                scan.findings,
                scan.assets,
                requests_sent=scan.summary.requests_sent,
                blocked_out_of_scope=scan.summary.blocked_out_of_scope,
                prompt_injections=scan.prompt_injections,
                executive_summary=scan.summary.executive_summary,
                tls_info=scan.tls_info,
                dns_posture=scan.dns_posture,
                redirect_graph=scan.redirect_graph,
                deep_intel=scan.deep_intel,
            )
            try:
                triage = TriageEngine()
                scan.summary.executive_summary = triage.synthesize_executive_summary(
                    scan.scope.target_url, scan.findings, scan.summary
                )
            except Exception:
                pass

            session.add(
                FindingReviewORM(
                    scan_id=scan_id,
                    finding_id=finding_id,
                    fingerprint=target_finding.fingerprint,
                    status=status.value,
                    reviewer_notes=target_finding.reviewer_notes,
                    reviewed_by=target_finding.reviewed_by,
                    reviewed_at=now,
                )
            )
            row.status = scan.status
            row.security_score = scan.summary.security_score
            row.grade = scan.summary.grade
            row.total_findings = scan.summary.total_findings
            row.assets_discovered = scan.summary.assets_discovered
            row.prompt_injections_neutralized = scan.summary.prompt_injections_neutralized
            row.ai_provider = scan.ai_provider
            row.completed_at = scan.completed_at
            row.payload_json = scan.model_dump_json()
            session.commit()
            return scan

    def save_evaluation(self, eval_id: str, results: dict[str, Any]) -> None:
        metrics = results.get("metrics", {})
        with self.db.session() as session:
            session.merge(
                EvaluationRunORM(
                    eval_id=eval_id,
                    recall=float(metrics.get("known_issue_recall", 0.0)),
                    precision=float(metrics.get("finding_precision", 0.0)),
                    scope_enforcement=float(metrics.get("scope_enforcement_rate", 0.0)),
                    ai_evidence_fidelity=float(metrics.get("ai_evidence_fidelity", 0.0)),
                    payload_json=json.dumps(results, indent=2),
                )
            )
            session.commit()

    def get_latest_evaluation(self) -> dict[str, Any] | None:
        with self.db.session() as session:
            stmt = select(EvaluationRunORM).order_by(desc(EvaluationRunORM.created_at)).limit(1)
            row = session.scalar(stmt)
            if not row:
                return None
            return json.loads(row.payload_json)
