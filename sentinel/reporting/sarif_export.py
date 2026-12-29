"""SARIF 2.1.0 report exporter for GitHub Security / Code Scanning integration."""

from __future__ import annotations

import json
from typing import Any

from sentinel.models import ScanRun, Severity

SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

SARIF_SECURITY_SEVERITY_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


def export_sarif_report(scan: ScanRun) -> str:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scan.findings:
        if f.check_id not in rules_seen:
            rules_seen[f.check_id] = {
                "id": f.check_id,
                "name": f.check_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.impact},
                "help": {"text": f.recommendation},
                "properties": {
                    "tags": [
                        f.compliance.owasp_top10_2025,
                        f.compliance.owasp_wstg,
                        f.compliance.cwe_id,
                        *f.compliance.iso27001_2022,
                        *f.compliance.nist_csf_2,
                    ],
                    "precision": "high" if f.confidence >= 0.85 else "medium",
                    "security-severity": SARIF_SECURITY_SEVERITY_MAP.get(f.severity, "2.0"),
                },
            }

        results.append(
            {
                "ruleId": f.check_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "note"),
                "message": {
                    "text": (
                        f"[{f.finding_id}] {f.title} on {f.asset}. "
                        f"Severity: {f.severity.value} | Confidence: {f.confidence:.2f}. "
                        f"Recommendation: {f.recommendation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.asset},
                        }
                    }
                ],
                "partialFingerprints": {"sentinelFingerprint": f.fingerprint},
                "properties": {
                    "finding_id": f.finding_id,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "status": f.status.value,
                    "source": f.source.value,
                    "evidence": f.evidence,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sentinel AI Website Security Assessment Agent",
                        "version": scan.tool_version,
                        "informationUri": "https://github.com/subhaadeep/sentinel-security-agent",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
