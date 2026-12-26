"""Deterministic HTTPS & TLS transport checks."""

from __future__ import annotations

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import Finding, FindingSource, Severity, TLSInfo

DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ADH", "AECDH")


def run_tls_https_checks(target_url: str, tls_info: TLSInfo | None) -> list[Finding]:
    """Evaluate TLS handshake, certificate validity, and HTTPS upgrade posture."""
    findings: list[Finding] = []
    if tls_info is None:
        return findings

    if not tls_info.https_enabled:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="TLS-001",
                title="Target served over unencrypted HTTP",
                category="tls",
                severity=Severity.HIGH,
                confidence=0.98,
                evidence={
                    "scheme": "http",
                    "host": tls_info.host,
                    "port": tls_info.port,
                    "https_enabled": False,
                },
                raw_evidence=tls_info.model_dump(mode="json"),
                impact="Traffic, session cookies, and submitted credentials can be intercepted or altered in transit.",
                recommendation="Enable HTTPS with a valid TLS 1.2/1.3 certificate and redirect all HTTP requests via 301/308 to HTTPS.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TLS-001"),
            )
        )
        return findings

    # Check HTTP -> HTTPS redirect
    if tls_info.http_redirects_to_https is False:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="TLS-002",
                title="Plain HTTP endpoint does not redirect to HTTPS",
                category="tls",
                severity=Severity.MEDIUM,
                confidence=0.92,
                evidence={
                    "http_redirects_to_https": False,
                    "http_redirect_target": tls_info.http_redirect_target,
                },
                raw_evidence=tls_info.model_dump(mode="json"),
                impact="Users typing the bare domain may remain on plaintext HTTP and be exposed to downgrade or interception.",
                recommendation="Configure the HTTP (port 80) listener to issue a 301 or 308 permanent redirect to the HTTPS origin.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TLS-002"),
            )
        )

    # Deprecated TLS protocol
    if tls_info.protocol_version in DEPRECATED_PROTOCOLS:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="TLS-003",
                title=f"Deprecated TLS protocol negotiated ({tls_info.protocol_version})",
                category="tls",
                severity=Severity.HIGH,
                confidence=0.99,
                evidence={
                    "protocol_version": tls_info.protocol_version,
                    "cipher_name": tls_info.cipher_name,
                },
                raw_evidence=tls_info.model_dump(mode="json"),
                impact="Legacy TLS protocols are vulnerable to known cryptographic attacks and fail modern compliance baselines.",
                recommendation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 (AEAD ciphers) and TLS 1.3.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TLS-003"),
            )
        )

    # Certificate verification failure
    if tls_info.verified is False:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="TLS-004",
                title="TLS certificate verification failed",
                category="tls",
                severity=Severity.HIGH,
                confidence=0.96,
                evidence={
                    "verified": False,
                    "error": tls_info.error,
                    "host": tls_info.host,
                },
                raw_evidence=tls_info.model_dump(mode="json"),
                impact="Browsers will display trust warnings and clients cannot reliably authenticate the server identity.",
                recommendation="Install a valid certificate chain issued by a trusted CA matching the target hostname.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TLS-004"),
            )
        )

    # Certificate expiry check
    if tls_info.days_until_expiry is not None:
        if tls_info.days_until_expiry < 0:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=target_url,
                    check_id="TLS-005",
                    title="TLS certificate is expired",
                    category="tls",
                    severity=Severity.HIGH,
                    confidence=0.99,
                    evidence={
                        "not_after": tls_info.not_after,
                        "days_until_expiry": tls_info.days_until_expiry,
                    },
                    raw_evidence=tls_info.model_dump(mode="json"),
                    impact="Expired certificates break client trust verification and indicate lapsed certificate lifecycle management.",
                    recommendation="Renew and deploy a fresh TLS certificate immediately and automate certificate renewal (e.g., ACME).",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("TLS-005"),
                )
            )
        elif tls_info.days_until_expiry <= 21:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=target_url,
                    check_id="TLS-005",
                    title=f"TLS certificate expires in {tls_info.days_until_expiry} days",
                    category="tls",
                    severity=Severity.LOW,
                    confidence=0.98,
                    evidence={
                        "not_after": tls_info.not_after,
                        "days_until_expiry": tls_info.days_until_expiry,
                    },
                    raw_evidence=tls_info.model_dump(mode="json"),
                    impact="Imminent certificate expiration risks service outage and browser security errors.",
                    recommendation="Verify automated renewal jobs or schedule certificate renewal before expiration.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("TLS-005"),
                )
            )

    # Weak cipher check
    if tls_info.cipher_name and any(tok in tls_info.cipher_name.upper() for tok in WEAK_CIPHER_TOKENS):
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="TLS-003",
                title=f"Weak TLS cipher suite negotiated ({tls_info.cipher_name})",
                category="tls",
                severity=Severity.MEDIUM,
                confidence=0.95,
                evidence={
                    "cipher_name": tls_info.cipher_name,
                    "cipher_bits": tls_info.cipher_bits,
                    "protocol_version": tls_info.protocol_version,
                },
                raw_evidence=tls_info.model_dump(mode="json"),
                impact="Weak cryptographic ciphers reduce confidentiality guarantees of TLS sessions.",
                recommendation="Restrict TLS cipher suites to modern AEAD suites (AES-GCM, ChaCha20-Poly1305) with PFS.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TLS-003"),
            )
        )

    # Weak certificate signature hash or key length (TLS-006)
    sig_alg = (tls_info.signature_algorithm or "").lower()
    weak_sig = any(tok in sig_alg for tok in ("sha1", "md5"))
    key_alg = (tls_info.key_algorithm or "").upper()
    weak_key = (
        (key_alg in {"RSA", "DSA"} and tls_info.key_bits is not None and tls_info.key_bits < 2048)
        or (key_alg == "EC" and tls_info.key_bits is not None and tls_info.key_bits < 224)
    )
    if weak_sig or weak_key:
        reasons: list[str] = []
        if weak_sig:
            reasons.append(f"weak signature hash ({tls_info.signature_algorithm})")
        if weak_key:
            reasons.append(f"insufficient {key_alg} key length ({tls_info.key_bits} bits)")
        findings.append(
            Finding(
                finding_id="TMP",
                asset=target_url,
                check_id="TLS-006",
                title=f"Weak TLS certificate cryptography: {', '.join(reasons)}",
                category="tls",
                severity=Severity.HIGH,
                confidence=0.97,
                evidence={
                    "key_algorithm": tls_info.key_algorithm,
                    "key_bits": tls_info.key_bits,
                    "signature_algorithm": tls_info.signature_algorithm,
                    "tls_grade": tls_info.tls_grade,
                },
                raw_evidence=tls_info.model_dump(mode="json"),
                impact="Deprecated hash algorithms (SHA-1/MD5) or short public keys (RSA/DSA < 2048 bits) weaken server identity verification and violate modern CA/Browser Forum standards.",
                recommendation="Reissue the TLS certificate using SHA-256 (or stronger) with at least RSA-2048 or ECDSA P-256 (EC-256) / Ed25519 keys.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("TLS-006"),
            )
        )

    return findings
