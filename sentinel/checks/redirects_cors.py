"""Deterministic redirect chain and passive CORS security checks."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import AssetRecord, Finding, FindingSource, RedirectHop, Severity

OPEN_REDIRECT_PARAMS = {"next", "redirect", "redirect_uri", "return", "return_url", "url", "goto", "dest", "continue"}


def run_redirect_and_cors_checks(
    assets: list[AssetRecord],
    redirect_graph: list[RedirectHop],
) -> list[Finding]:
    """Audit redirect safety (scope escape, downgrade, hints) and passive CORS headers."""
    findings: list[Finding] = []

    # 1. Redirect graph inspection
    for hop in redirect_graph:
        if hop.blocked:
            src_host = (urlparse(hop.source_url).hostname or "").lower()
            dst_host = (urlparse(hop.target_url).hostname or "").lower()
            same_host_excluded = bool(src_host and src_host == dst_host and "excluded path" in (hop.block_reason or "").lower())
            if same_host_excluded:
                title = "Redirect to excluded same-host path blocked by ScopeGuard"
                impact = (
                    "Endpoint redirects users to a same-host path excluded from automated crawling "
                    "(for example, /logout or /delete); verify the redirect target is intentional."
                )
                recommendation = "Confirm excluded-path redirects match intended application flow and require appropriate auth/CSRF checks."
            else:
                title = "Out-of-scope redirect destination observed (blocked by ScopeGuard)"
                impact = (
                    "Endpoint redirects users to an external host outside the approved assessment boundary; "
                    "verify whether this external redirect is intentional and allowlisted."
                )
                recommendation = "Confirm external redirects are strictly allowlisted server-side and cannot be abused as an open redirect."
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=hop.source_url,
                    check_id="REDIR-001",
                    title=title,
                    category="redirects",
                    severity=Severity.INFO if same_host_excluded else Severity.LOW,
                    confidence=0.99,
                    evidence={
                        "source_url": hop.source_url,
                        "redirect_target": hop.target_url,
                        "status_code": hop.status_code,
                        "blocked_by_scope_guard": True,
                        "same_host_excluded_path": same_host_excluded,
                        "block_reason": hop.block_reason,
                    },
                    raw_evidence=hop.model_dump(mode="json"),
                    impact=impact,
                    recommendation=recommendation,
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("REDIR-001"),
                )
            )
        if hop.protocol_downgrade:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=hop.source_url,
                    check_id="REDIR-002",
                    title="HTTPS-to-HTTP protocol downgrade in redirect chain",
                    category="redirects",
                    severity=Severity.HIGH,
                    confidence=0.99,
                    evidence={
                        "source_url": hop.source_url,
                        "target_url": hop.target_url,
                        "status_code": hop.status_code,
                        "protocol_downgrade": True,
                    },
                    raw_evidence=hop.model_dump(mode="json"),
                    impact="Redirecting from HTTPS to plaintext HTTP exposes subsequent requests and cookies to interception.",
                    recommendation="Update redirect targets to use HTTPS exclusively.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("REDIR-002"),
                )
            )

    # 2. Per-asset CORS and passive open-redirect query-parameter hints
    for asset in assets:
        if asset.status_code is None:
            continue

        # Passive open-redirect parameter observation (flagged as low confidence for human review)
        qs = parse_qs(urlparse(asset.final_url).query)
        matched_params = [k for k in qs if k.lower() in OPEN_REDIRECT_PARAMS]
        if matched_params:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="REDIR-003",
                    title=f"Redirect-like query parameter observed ({', '.join(matched_params)})",
                    category="redirects",
                    severity=Severity.INFO,
                    confidence=0.60,
                    reproducibility="manual_verification",
                    evidence={
                        "url": asset.final_url,
                        "parameters": matched_params,
                        "passive_observation_only": True,
                    },
                    raw_evidence={"query_params": matched_params},
                    impact="URL accepts navigation/redirect parameters; passive observation alone cannot prove open-redirect exploitability.",
                    recommendation="Manually verify server-side redirect validation restricts targets to relative paths or an explicit domain allowlist.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("REDIR-003"),
                )
            )

        headers = {k.lower(): v for k, v in asset.headers.items()}
        acao = headers.get("access-control-allow-origin", "").strip()
        acac = headers.get("access-control-allow-credentials", "").strip().lower()

        if acao == "*" and acac == "true":
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="CORS-001",
                    title="Overly permissive CORS policy: wildcard origin with credentials enabled",
                    category="cors",
                    severity=Severity.HIGH,
                    confidence=0.98,
                    evidence={
                        "access_control_allow_origin": acao,
                        "access_control_allow_credentials": acac,
                    },
                    raw_evidence={"headers": headers},
                    impact="Combining Access-Control-Allow-Origin: * with Allow-Credentials: true signals a broken cross-origin trust boundary that may reflect arbitrary origins if misconfigured.",
                    recommendation="Replace wildcard CORS with an explicit allowlist of trusted origins when credentials are enabled.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("CORS-001"),
                )
            )
        elif acao == "*" and asset.page_type == "api_json":
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="CORS-002",
                    title="Wildcard Access-Control-Allow-Origin (*) observed on API endpoint",
                    category="cors",
                    severity=Severity.LOW,
                    confidence=0.78,
                    reproducibility="manual_verification",
                    evidence={
                        "access_control_allow_origin": acao,
                        "page_type": asset.page_type,
                    },
                    raw_evidence={"headers": headers},
                    impact="Any website can read unauthenticated responses from this API endpoint; acceptable only for intentionally public read-only data.",
                    recommendation="Confirm this API endpoint serves strictly public non-sensitive data; otherwise restrict Access-Control-Allow-Origin to explicit trusted origins.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("CORS-002"),
                )
            )

    return findings
