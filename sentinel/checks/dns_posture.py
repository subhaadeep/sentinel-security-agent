"""Passive DNS security posture and optional read-only CT subdomain checks for public domains."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import Finding, FindingSource, Severity

_DMARC_POLICY_RE = re.compile(r"(?i)(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b")
_MULTIPART_PUBLIC_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "net.uk",
        "co.in",
        "org.in",
        "gov.in",
        "ac.in",
        "net.in",
        "nic.in",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.nz",
        "com.br",
        "co.za",
        "co.kr",
        "com.sg",
        "com.hk",
        "com.mx",
        "co.id",
    }
)
_CRT_SH_MAX_BYTES = 524_288


def _is_definitive_missing_record_error(exc: Exception) -> bool:
    """Return True for NXDOMAIN/NoAnswer/NoNameservers; False for transient DNS timeouts/errors."""
    if isinstance(exc, (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers)):
        return True
    if isinstance(exc, (dns.exception.Timeout, dns.resolver.LifetimeTimeout, TimeoutError, OSError)):
        return False
    msg = str(exc).lower()
    return "nxdomain" in msg or "noanswer" in msg or "no answer" in msg


def _is_public_domain(host: str) -> bool:
    if not host or host in ("localhost", "localhost.localdomain") or "." not in host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        return True


def _base_domain(host: str) -> str:
    """Extract registrable apex domain handling multi-part TLDs and subdomains."""
    cleaned = host.lower().strip().rstrip(".")
    parts = cleaned.split(".")
    if len(parts) <= 2:
        return cleaned
    if ".".join(parts[-2:]) in _MULTIPART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def query_crt_sh_subdomains(domain: str, *, timeout: float = 4.0, limit: int = 50) -> list[str]:
    """Best-effort read-only Certificate Transparency lookup via public crt.sh JSON API (byte-capped)."""
    effective_timeout = min(max(timeout, 0.5), 4.0)
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    suffix = f".{domain.lower()}"
    hosts: set[str] = set()
    try:
        import json

        with httpx.Client(timeout=effective_timeout, follow_redirects=True) as client:
            with client.stream("GET", url, headers={"Accept": "application/json"}) as resp:
                if resp.status_code != 200:
                    return []
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes(chunk_size=16384):
                    remaining = _CRT_SH_MAX_BYTES - total
                    if remaining <= 0:
                        return []
                    chunks.append(chunk[:remaining])
                    total += len(chunks[-1])
                payload = json.loads(b"".join(chunks).decode("utf-8", errors="replace"))
            if not isinstance(payload, list):
                return []
            for entry in payload:
                if not isinstance(entry, dict):
                    continue
                raw_names = str(entry.get("name_value") or "")
                for line in raw_names.splitlines():
                    cleaned = line.strip().lower().lstrip("*.").rstrip(".")
                    if not cleaned or " " in cleaned:
                        continue
                    if cleaned == domain.lower() or cleaned.endswith(suffix):
                        hosts.add(cleaned)
                        if len(hosts) >= limit:
                            return sorted(hosts)
    except Exception:
        return []
    return sorted(hosts)[:limit]


def run_dns_posture_checks(
    target_url: str,
    *,
    enabled: bool = True,
    deep_scan: bool = False,
) -> tuple[dict, list[Finding]]:
    """Query passive TXT/CAA/MX/NS/DNSSEC/MTA-STS DNS records (and CT logs in deep_scan mode)."""
    host = (urlparse(target_url).hostname or "").lower().rstrip(".")
    posture: dict = {
        "domain": host,
        "checked": False,
        "spf": [],
        "dmarc": [],
        "caa": [],
        "mx": [],
        "ns": [],
        "dnssec": False,
        "mta_sts": [],
        "ct_subdomains": [],
        "errors": [],
    }
    findings: list[Finding] = []

    if not enabled or not _is_public_domain(host):
        return posture, findings

    domain = _base_domain(host)
    posture["domain"] = domain
    posture["checked"] = True
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.0

    # 1. SPF (DNS-001 missing, DNS-004 permissive +all / ?all)
    spf_lookup_ok = True
    try:
        answers = resolver.resolve(domain, "TXT")
        txts = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        posture["spf"] = [t for t in txts if t.lower().startswith("v=spf1")]
    except Exception as exc:
        posture["spf"] = []
        if not _is_definitive_missing_record_error(exc):
            spf_lookup_ok = False
            posture["errors"].append(f"SPF lookup error: {exc.__class__.__name__}")

    if spf_lookup_ok and not posture["spf"]:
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
    else:
        for spf_rec in posture["spf"]:
            spf_low = spf_rec.lower()
            if "+all" in spf_low or "?all" in spf_low:
                mechanism = "+all" if "+all" in spf_low else "?all"
                severity = Severity.MEDIUM if mechanism == "+all" else Severity.LOW
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=target_url,
                        check_id="DNS-004",
                        title=f"Permissive SPF policy ({mechanism}) for {domain}",
                        category="dns",
                        severity=severity,
                        confidence=0.94,
                        evidence={"domain": domain, "spf_record": spf_rec, "mechanism": mechanism},
                        raw_evidence={"domain": domain, "spf_record": spf_rec},
                        impact="Permissive '+all' (pass) or '?all' (neutral) SPF mechanisms allow unauthorized senders to pass or evade SPF anti-spoofing checks.",
                        recommendation="Restrict authorized senders explicitly and end the SPF record with '-all' (hard fail) or '~all' (soft fail with DMARC enforcement).",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("DNS-004"),
                    )
                )
                break

    # 2. DMARC (DNS-002 missing, DNS-005 p=none monitoring-only)
    dmarc_lookup_ok = True
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        txts = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        posture["dmarc"] = [t for t in txts if t.lower().startswith("v=dmarc1")]
    except Exception as exc:
        posture["dmarc"] = []
        if not _is_definitive_missing_record_error(exc):
            dmarc_lookup_ok = False
            posture["errors"].append(f"DMARC lookup error: {exc.__class__.__name__}")

    if dmarc_lookup_ok and not posture["dmarc"]:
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
    else:
        for dmarc_rec in posture["dmarc"]:
            m = _DMARC_POLICY_RE.search(dmarc_rec)
            if m and m.group(1).lower() == "none":
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=target_url,
                        check_id="DNS-005",
                        title=f"DMARC policy is monitoring-only (p=none) for {domain}",
                        category="dns",
                        severity=Severity.INFO,
                        confidence=0.92,
                        evidence={"domain": f"_dmarc.{domain}", "dmarc_record": dmarc_rec, "policy": "none"},
                        raw_evidence={"domain": f"_dmarc.{domain}", "dmarc_record": dmarc_rec},
                        impact="A p=none policy only reports failures without instructing receiving mail servers to quarantine or reject spoofed mail.",
                        recommendation="Once legitimate mail streams are verified via DMARC reports, advance the policy to p=quarantine and then p=reject.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("DNS-005"),
                    )
                )
                break

    # 3. CAA
    caa_lookup_ok = True
    try:
        answers = resolver.resolve(domain, "CAA")
        posture["caa"] = [r.to_text() for r in answers]
    except Exception as exc:
        posture["caa"] = []
        if not _is_definitive_missing_record_error(exc):
            caa_lookup_ok = False
            posture["errors"].append(f"CAA lookup error: {exc.__class__.__name__}")

    if caa_lookup_ok and not posture["caa"]:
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

    # 4. MX & NS inventory
    try:
        answers = resolver.resolve(domain, "MX")
        posture["mx"] = sorted(r.to_text() for r in answers)[:10]
    except Exception:
        posture["mx"] = []

    try:
        answers = resolver.resolve(domain, "NS")
        posture["ns"] = sorted(r.to_text() for r in answers)[:10]
    except Exception:
        posture["ns"] = []

    # 5. DNS-006: DNSSEC (DNSKEY/DS) & MTA-STS
    has_dnssec = False
    dnssec_lookup_ok = True
    for rtype in ("DNSKEY", "DS"):
        try:
            answers = resolver.resolve(domain, rtype)
            if len(answers) > 0:
                has_dnssec = True
                break
        except Exception as exc:
            if not _is_definitive_missing_record_error(exc):
                dnssec_lookup_ok = False
                posture["errors"].append(f"{rtype} lookup error: {exc.__class__.__name__}")
            continue
    posture["dnssec"] = has_dnssec

    mta_lookup_ok = True
    try:
        answers = resolver.resolve(f"_mta-sts.{domain}", "TXT")
        txts = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        posture["mta_sts"] = [t for t in txts if t.lower().startswith("v=sts")]
    except Exception as exc:
        posture["mta_sts"] = []
        if not _is_definitive_missing_record_error(exc):
            mta_lookup_ok = False
            posture["errors"].append(f"MTA-STS lookup error: {exc.__class__.__name__}")

    missing_infra: list[str] = []
    if dnssec_lookup_ok and not has_dnssec:
        missing_infra.append("DNSSEC (DNSKEY/DS)")
    if mta_lookup_ok and posture["mx"] and not posture["mta_sts"]:
        missing_infra.append("MTA-STS (_mta-sts TXT)")

    if missing_infra:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="DNS-006",
                title=f"DNS/email transport hardening opportunity: {', '.join(missing_infra)}",
                category="dns",
                severity=Severity.INFO,
                confidence=0.82,
                evidence={
                    "domain": domain,
                    "dnssec": has_dnssec,
                    "mta_sts_present": bool(posture["mta_sts"]),
                    "missing": missing_infra,
                },
                raw_evidence={
                    "domain": domain,
                    "dnssec": has_dnssec,
                    "mta_sts": posture["mta_sts"],
                },
                impact="Lack of DNSSEC reduces protection against DNS response spoofing; missing MTA-STS permits opportunistic SMTP TLS downgrade for mail delivery.",
                recommendation="Consider enabling DNSSEC signing at your registrar/DNS provider and publishing an MTA-STS policy if the domain receives email.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("DNS-006"),
            )
        )

    # 6. Certificate Transparency subdomain discovery (deep_scan mode only)
    if deep_scan:
        posture["ct_subdomains"] = query_crt_sh_subdomains(domain, timeout=4.0, limit=50)

    return posture, findings
