"""Approved passive scanner integration (OWASP ZAP Baseline)."""

from sentinel.scanner.zap_baseline import (
    ZAPAdapterStatus,
    detect_zap_availability,
    parse_zap_baseline_json,
    run_zap_baseline_passive,
)

__all__ = [
    "ZAPAdapterStatus",
    "detect_zap_availability",
    "parse_zap_baseline_json",
    "run_zap_baseline_passive",
]
