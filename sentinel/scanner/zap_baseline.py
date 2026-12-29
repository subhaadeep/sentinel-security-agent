"""OWASP ZAP Baseline passive integration & JSON report normalizer.

Supports:
1. Importing real OWASP ZAP Baseline JSON reports directly into Sentinel's canonical Finding schema.
2. Executing passive OWASP ZAP Baseline (`docker` or `zap-baseline.py`) strictly when enabled
   in an approved environment and validated by ScopeGuard.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.config import get_settings
from sentinel.discovery.scope_guard import ScopeGuard
from sentinel.models import ComplianceMapping, Finding, FindingSource, Severity

ZAP_RISK_MAP: dict[str, Severity] = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
}

ZAP_CONFIDENCE_MAP: dict[str, float] = {
    "3": 0.95,  # High
    "2": 0.80,  # Medium
    "1": 0.60,  # Low
    "0": 0.40,  # False Positive / User Confirm
}

HTML_TAG_RE = re.compile(r"<[^>]+>")


@dataclass
class ZAPAdapterStatus:
    docker_available: bool
    zap_cli_available: bool
    execution_enabled: bool
    mode: str


def _strip_html(text: str) -> str:
    return HTML_TAG_RE.sub("", text or "").strip()


def detect_zap_availability() -> ZAPAdapterStatus:
    settings = get_settings()
    docker_ok = shutil.which("docker") is not None
    zap_cli_ok = shutil.which("zap-baseline.py") is not None or shutil.which("zap.sh") is not None
    if settings.enable_zap_execution and (zap_cli_ok or docker_ok):
        mode = "live_passive_execution_ready"
    else:
        mode = "json_import_and_native_passive_checks"
    return ZAPAdapterStatus(
        docker_available=docker_ok,
        zap_cli_available=zap_cli_ok,
        execution_enabled=settings.enable_zap_execution,
        mode=mode,
    )


def parse_zap_baseline_json(payload: dict[str, Any], *, allowed_origin_check: ScopeGuard | None = None) -> list[Finding]:
    """Normalize an official OWASP ZAP JSON report into canonical Sentinel Findings."""
    if not isinstance(payload, dict):
        raise ValueError("ZAP report payload must be a JSON object.")
    findings: list[Finding] = []
    sites = payload.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]
    elif not isinstance(sites, list):
        raise ValueError("ZAP report 'site' field must be an object or array.")

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name", "") or "")
        alerts = site.get("alerts", [])
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "00000")
            title = str(alert.get("name") or alert.get("alert") or f"ZAP Alert {plugin_id}")
            risk_code = str(alert.get("riskcode", "1"))
            conf_code = str(alert.get("confidence", "2"))
            cwe_raw = str(alert.get("cweid", "693"))
            cwe_id = f"CWE-{cwe_raw}" if cwe_raw.isdigit() else "CWE-693"

            raw_instances = alert.get("instances", [])
            instances = [i for i in raw_instances if isinstance(i, dict)] if isinstance(raw_instances, list) else []
            sample_uri = str(instances[0].get("uri", site_name) if instances else site_name)
            if allowed_origin_check and sample_uri:
                if not allowed_origin_check.check_url(sample_uri, context="zap_import").allowed:
                    continue

            try:
                raw_count = int(alert.get("count", 1) or 1)
            except (ValueError, TypeError):
                raw_count = 1
            instances_count = len(instances) or max(raw_count, 1)

            severity = ZAP_RISK_MAP.get(risk_code, Severity.LOW)
            confidence = ZAP_CONFIDENCE_MAP.get(conf_code, 0.75)
            desc = _strip_html(str(alert.get("desc", ""))) or "Observed by OWASP ZAP passive scan rule."
            solution = _strip_html(str(alert.get("solution", ""))) or "Review OWASP ZAP remediation guidance."

            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=sample_uri or site_name or "unknown",
                    check_id=f"ZAP-{plugin_id}",
                    title=f"[ZAP Passive] {title}",
                    category="zap_passive",
                    severity=severity,
                    confidence=confidence,
                    evidence={
                        "zap_plugin_id": plugin_id,
                        "risk_desc": str(alert.get("riskdesc", "") or ""),
                        "instances_count": instances_count,
                        "sample_uri": sample_uri,
                        "sample_evidence": (str(instances[0].get("evidence", ""))[:240] if instances else ""),
                    },
                    raw_evidence={
                        "pluginid": plugin_id,
                        "alertRef": alert.get("alertRef"),
                        "cweid": cwe_raw,
                        "wascid": alert.get("wascid"),
                        "instances": instances[:5],
                    },
                    impact=desc[:500],
                    recommendation=solution[:500],
                    source=FindingSource.OWASP_ZAP_BASELINE,
                    compliance=ComplianceMapping(
                        owasp_top10_2025="A02:2025 Security Misconfiguration",
                        owasp_wstg="WSTG-CONF-07",
                        iso27001_2022=["A.8.9", "A.8.26"],
                        nist_csf_2=["DE.CM-09", "PR.PS-01"],
                        cwe_id=cwe_id,
                    ),
                )
            )

    return findings


def run_zap_baseline_passive(scope_guard: ScopeGuard, timeout_seconds: int = 120) -> list[Finding]:
    """Run passive OWASP ZAP Baseline in an explicitly approved environment."""
    scope_guard.require_authorization()
    status = detect_zap_availability()
    if not status.execution_enabled:
        raise RuntimeError(
            "Live OWASP ZAP execution is disabled (set SENTINEL_ENABLE_ZAP_EXECUTION=true in an approved environment, "
            "or import an existing ZAP JSON report)."
        )

    decision = scope_guard.check_url(scope_guard.config.target_url, context="zap_baseline")
    if not decision.allowed:
        raise PermissionError(f"Target blocked by ScopeGuard before ZAP execution: {decision.reason}")

    with tempfile.TemporaryDirectory(prefix="sentinel_zap_") as tmpdir:
        report_file = Path(tmpdir) / "zap_report.json"
        if status.zap_cli_available and shutil.which("zap-baseline.py"):
            cmd = [
                "zap-baseline.py",
                "-t",
                decision.normalized_url,
                "-J",
                str(report_file),
                "-m",
                "1",
                "-I",
            ]
        elif status.docker_available:
            cmd = [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{tmpdir}:/zap/wrk:rw",
                "ghcr.io/zaproxy/zaproxy:stable",
                "zap-baseline.py",
                "-t",
                decision.normalized_url,
                "-J",
                "zap_report.json",
                "-m",
                "1",
                "-I",
            ]
        else:
            raise RuntimeError("Neither zap-baseline.py nor docker is installed on this host.")

        subprocess.run(cmd, check=False, timeout=timeout_seconds, capture_output=True, text=True)
        if not report_file.exists():
            return []
        payload = json.loads(report_file.read_text(encoding="utf-8"))
        return parse_zap_baseline_json(payload, allowed_origin_check=scope_guard)
