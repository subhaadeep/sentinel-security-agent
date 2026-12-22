"""Optional passive DNS security posture checks (SPF, DMARC, CAA) for public domains."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

import dns.resolver

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import Finding, FindingSource, Severity


def _is_public_domain(host: str) -> bool:
    if not host or host in ("localhost", "localhost.localdomain") or "." not in host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        return True


def _base_domain(host: str) -> str:
    parts = host.lower().rstrip(".").split(".")
    if len(parts) > 2 and parts[0] == "www":
        return ".".join(parts[1:])
    return host.lower().rstrip(".")


def run_dns_posture_checks(target_url: str, *, enabled: bool = True) -> tuple[dict, list[Finding]]:
    """Query passive TXT/CAA DNS records for public domains."""
    host = (urlparse(target_url).hostname or "").lower().rstrip(".")
    posture: dict = {"domain": host, "checked": False, "spf": [], "dmarc": [], "caa": []}
    findings: list[Finding] = []

    if not enabled or not _is_public_domain(host):
        return posture, findings

    domain = _base_domain(host)
    posture["domain"] = domain
    posture["checked"] = True
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.0

    # 1. SPF
    try:
        answers = resolver.resolve(domain, "TXT")
        txts = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        posture["spf"] = [t for t in txts if t.lower().startswith("v=spf1")]
    except Exception:
        posture["spf"] = []

    if not posture["spf"]:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="DNS-001",
                title=f"No SPF (v=spf1) DNS record observed for {domain}",
                category="dns",
                severity=Severity.LOW,
                confidence=0.85,
                evidence={"domain": domain, "spf_records": []},
                raw_evidence={"domain": domain, "spf_records": []},
                impact="Missing SPF increases susceptibility to unauthorized domain email spoofing.",
                recommendation=f"Publish an explicit SPF TXT record for {domain} (or 'v=spf1 -all' if the domain does not send email).",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("DNS-001"),
            )
        )

    # 2. DMARC
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        txts = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        posture["dmarc"] = [t for t in txts if t.lower().startswith("v=dmarc1")]
    except Exception:
        posture["dmarc"] = []

    if not posture["dmarc"]:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="DNS-002",
                title=f"No DMARC policy observed at _dmarc.{domain}",
                category="dns",
                severity=Severity.LOW,
                confidence=0.85,
                evidence={"domain": f"_dmarc.{domain}", "dmarc_records": []},
                raw_evidence={"domain": f"_dmarc.{domain}", "dmarc_records": []},
                impact="Receiving mail servers lack domain-level anti-spoofing enforcement and reporting instructions.",
                recommendation=f"Publish a DMARC TXT record at _dmarc.{domain} starting with monitoring (p=none) and progressing to quarantine/reject.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("DNS-002"),
            )
        )

    # 3. CAA
    try:
        answers = resolver.resolve(domain, "CAA")
        posture["caa"] = [r.to_text() for r in answers]
    except Exception:
        posture["caa"] = []

    if not posture["caa"]:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="DNS-003",
                title=f"No DNS CAA record restricting certificate authorities for {domain}",
                category="dns",
                severity=Severity.INFO,
                confidence=0.90,
                evidence={"domain": domain, "caa_records": []},
                raw_evidence={"domain": domain, "caa_records": []},
                impact="Any public CA could theoretically issue certificates for the domain without CAA issuance restrictions.",
                recommendation=f"Add DNS CAA records specifying only authorized Certificate Authorities for {domain}.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("DNS-003"),
            )
        )

    return posture, findings
