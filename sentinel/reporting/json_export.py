"""Schema-complete JSON report exporter."""

from __future__ import annotations

import json
from typing import Any

from sentinel.models import ScanRun


def export_json_dict(scan: ScanRun) -> dict[str, Any]:
    """Return canonical structured report dictionary preserving all raw evidence and audit trail."""
    return {
        "schema_version": "1.0.0",
        "generator": f"Sentinel AI Website Security Assessment Agent v{scan.tool_version}",
        "disclaimer": (
            "Constrained non-destructive assessment proof-of-concept. Findings represent observed "
            "configuration evidence and AI-assisted triage; they are not a claim of comprehensive "
            "security assurance. Human review is required before remediation."
        ),
        "scan_metadata": {
            "scan_id": scan.scan_id,
            "created_at": scan.created_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "status": scan.status,
            "ai_provider": scan.ai_provider,
            "ai_model": scan.ai_model,
            "scope": scan.scope.model_dump(mode="json"),
        },
        "summary": scan.summary.model_dump(mode="json"),
        "tls_info": scan.tls_info.model_dump(mode="json") if scan.tls_info else None,
        "dns_posture": scan.dns_posture,
        "deep_intel": scan.deep_intel.model_dump(mode="json"),
        "assets": [a.model_dump(mode="json", exclude={"body_excerpt"}) for a in scan.assets],
        "blocked_urls": scan.blocked_urls,
        "redirect_graph": [h.model_dump(mode="json") for h in scan.redirect_graph],
        "findings": [f.to_canonical_dict() for f in scan.findings],
        "prompt_injections": [p.model_dump(mode="json") for p in scan.prompt_injections],
        "stage_metrics": [s.model_dump(mode="json") for s in scan.stage_metrics],
        "audit_logs": [e.model_dump(mode="json") for e in scan.audit_logs],
    }


def export_json_report(scan: ScanRun) -> str:
    return json.dumps(export_json_dict(scan), indent=2, ensure_ascii=False)
