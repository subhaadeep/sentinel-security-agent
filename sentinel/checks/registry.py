"""Compliance registry mapping every deterministic Sentinel check to
OWASP Top 10:2025, OWASP WSTG v4.2, ISO/IEC 27001:2022, NIST CSF 2.0, and CWE.
"""

from __future__ import annotations

from sentinel.models import ComplianceMapping

CHECK_REGISTRY: dict[str, ComplianceMapping] = {
    # Headers & CSP
    "WEB-HEADER-001": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CONF-12",
        iso27001_2022=["A.8.9", "A.8.26"],
        nist_csf_2=["PR.PS-01", "PR.DS-02"],
        cwe_id="CWE-693",
    ),
    "WEB-HEADER-002": ComplianceMapping(
        owasp_top10_2025="A05:2025 Injection",
        owasp_wstg="WSTG-CONF-12",
        iso27001_2022=["A.8.9", "A.8.28"],
        nist_csf_2=["PR.PS-01", "PR.PS-05"],
        cwe_id="CWE-693",
    ),
    "WEB-HEADER-003": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CONF-07",
        iso27001_2022=["A.8.24", "A.8.20"],
        nist_csf_2=["PR.DS-02", "PR.IR-01"],
        cwe_id="CWE-319",
    ),
    "WEB-HEADER-004": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CLNT-09",
        iso27001_2022=["A.8.9", "A.8.26"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-1021",
    ),
    "WEB-HEADER-005": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CONF-07",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-16",
    ),
    "WEB-HEADER-006": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CONF-07",
        iso27001_2022=["A.8.9", "A.8.12"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-200",
    ),
    "WEB-HEADER-007": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CONF-07",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-693",
    ),
    "WEB-HEADER-008": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CONF-07",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-693",
    ),
    # TLS / HTTPS
    "TLS-001": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24", "A.8.20"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-319",
    ),
    "TLS-002": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-319",
    ),
    "TLS-003": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02", "PR.PS-01"],
        cwe_id="CWE-327",
    ),
    "TLS-004": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-295",
    ),
    "TLS-005": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02", "ID.AM-02"],
        cwe_id="CWE-298",
    ),
    # Cookies
    "COOKIE-001": ComplianceMapping(
        owasp_top10_2025="A07:2025 Authentication Failures",
        owasp_wstg="WSTG-SESS-02",
        iso27001_2022=["A.8.5", "A.8.26"],
        nist_csf_2=["PR.AA-03", "PR.DS-02"],
        cwe_id="CWE-1004",
    ),
    "COOKIE-002": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-SESS-02",
        iso27001_2022=["A.8.24", "A.8.26"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-614",
    ),
    "COOKIE-003": ComplianceMapping(
        owasp_top10_2025="A01:2025 Broken Access Control",
        owasp_wstg="WSTG-SESS-02",
        iso27001_2022=["A.8.26"],
        nist_csf_2=["PR.AA-05"],
        cwe_id="CWE-1275",
    ),
    "COOKIE-004": ComplianceMapping(
        owasp_top10_2025="A07:2025 Authentication Failures",
        owasp_wstg="WSTG-SESS-02",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-565",
    ),
    # Redirects & CORS
    "REDIR-001": ComplianceMapping(
        owasp_top10_2025="A01:2025 Broken Access Control",
        owasp_wstg="WSTG-CLNT-04",
        iso27001_2022=["A.8.20", "A.8.26"],
        nist_csf_2=["PR.IR-01", "DE.CM-09"],
        cwe_id="CWE-601",
    ),
    "REDIR-002": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-319",
    ),
    "REDIR-003": ComplianceMapping(
        owasp_top10_2025="A01:2025 Broken Access Control",
        owasp_wstg="WSTG-CLNT-04",
        iso27001_2022=["A.8.26"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-601",
    ),
    "CORS-001": ComplianceMapping(
        owasp_top10_2025="A01:2025 Broken Access Control",
        owasp_wstg="WSTG-CLNT-07",
        iso27001_2022=["A.8.9", "A.8.26"],
        nist_csf_2=["PR.AA-05", "PR.DS-02"],
        cwe_id="CWE-942",
    ),
    "CORS-002": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CLNT-07",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-942",
    ),
    # DOM / Content / Forms / SRI
    "DOM-001": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-03",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-311",
    ),
    "DOM-002": ComplianceMapping(
        owasp_top10_2025="A08:2025 Software or Data Integrity Failures",
        owasp_wstg="WSTG-CLNT-01",
        iso27001_2022=["A.8.25", "A.8.28"],
        nist_csf_2=["PR.DS-02", "GV.SC-07"],
        cwe_id="CWE-353",
    ),
    "DOM-003": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-03",
        iso27001_2022=["A.8.24", "A.8.26"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-319",
    ),
    "DOM-004": ComplianceMapping(
        owasp_top10_2025="A01:2025 Broken Access Control",
        owasp_wstg="WSTG-SESS-05",
        iso27001_2022=["A.8.26", "A.8.28"],
        nist_csf_2=["PR.AA-05"],
        cwe_id="CWE-352",
    ),
    "DOM-005": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-CLNT-01",
        iso27001_2022=["A.8.28"],
        nist_csf_2=["PR.PS-01"],
        cwe_id="CWE-1022",
    ),
    # Info Disclosure & Hygiene
    "INFO-001": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-INFO-02",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.PS-01", "ID.AM-02"],
        cwe_id="CWE-200",
    ),
    "INFO-002": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-ATHN-06",
        iso27001_2022=["A.8.12", "A.8.26"],
        nist_csf_2=["PR.DS-01"],
        cwe_id="CWE-525",
    ),
    "INFO-003": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-INFO-05",
        iso27001_2022=["A.8.12", "A.8.28"],
        nist_csf_2=["PR.DS-01", "PR.DS-10"],
        cwe_id="CWE-615",
    ),
    "INFO-004": ComplianceMapping(
        owasp_top10_2025="A09:2025 Security Logging and Alerting Failures",
        owasp_wstg="WSTG-INFO-03",
        iso27001_2022=["A.5.24", "A.5.26"],
        nist_csf_2=["RS.CO-03", "GV.OC-03"],
        cwe_id="CWE-1059",
    ),
    "INFO-005": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-INFO-03",
        iso27001_2022=["A.8.9"],
        nist_csf_2=["PR.DS-01"],
        cwe_id="CWE-200",
    ),
    # DNS Posture
    "DNS-001": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-INFO-01",
        iso27001_2022=["A.8.20"],
        nist_csf_2=["PR.IR-01"],
        cwe_id="CWE-290",
    ),
    "DNS-002": ComplianceMapping(
        owasp_top10_2025="A02:2025 Security Misconfiguration",
        owasp_wstg="WSTG-INFO-01",
        iso27001_2022=["A.8.20"],
        nist_csf_2=["PR.IR-01"],
        cwe_id="CWE-290",
    ),
    "DNS-003": ComplianceMapping(
        owasp_top10_2025="A04:2025 Cryptographic Failures",
        owasp_wstg="WSTG-CRYP-01",
        iso27001_2022=["A.8.24"],
        nist_csf_2=["PR.DS-02"],
        cwe_id="CWE-295",
    ),
    # Adversarial / AI Security Telemetry
    "AI-SEC-001": ComplianceMapping(
        owasp_top10_2025="A05:2025 Injection",
        owasp_wstg="WSTG-INPV-01",
        iso27001_2022=["A.8.26", "A.8.28"],
        nist_csf_2=["DE.CM-09", "PR.IR-01"],
        cwe_id="CWE-74",
    ),
}


def get_compliance_mapping(check_id: str) -> ComplianceMapping:
    """Return the compliance mapping for a check_id, defaulting gracefully."""
    return CHECK_REGISTRY.get(check_id, ComplianceMapping())
