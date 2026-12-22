"""Deterministic Set-Cookie security attribute checks."""

from __future__ import annotations

from urllib.parse import urlparse

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import AssetRecord, Finding, FindingSource, Severity

SESSION_COOKIE_HINTS = ("session", "sess", "sid", "token", "auth", "jwt", "csrf", "xsrf", "login")


def parse_set_cookie(raw_header: str) -> dict:
    """Parse a single Set-Cookie header into name, flags, and attributes (redacting value)."""
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return {"name": "", "flags": set(), "attrs": {}, "redacted": raw_header[:40]}

    name, value = parts[0].split("=", 1)
    name = name.strip()
    flags: set[str] = set()
    attrs: dict[str, str] = {}

    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            flags.add(part.lower())

    # Data minimization: redact raw cookie value before storing evidence!
    masked_val = f"<redacted:{len(value)} chars>" if value else "<empty>"
    redacted_header = "; ".join([f"{name}={masked_val}", *parts[1:]])
    return {
        "name": name,
        "flags": flags,
        "attrs": attrs,
        "redacted": redacted_header,
    }


def _is_session_like(cookie_name: str) -> bool:
    low = cookie_name.lower()
    return any(hint in low for hint in SESSION_COOKIE_HINTS)


def run_cookie_checks(assets: list[AssetRecord]) -> list[Finding]:
    """Inspect Set-Cookie attributes across discovered assets."""
    findings: list[Finding] = []

    for asset in assets:
        if not asset.set_cookies:
            continue
        is_https = urlparse(asset.final_url).scheme == "https"

        for raw_cookie in asset.set_cookies:
            parsed = parse_set_cookie(raw_cookie)
            name = parsed["name"]
            if not name:
                continue
            flags = parsed["flags"]
            attrs = parsed["attrs"]
            session_like = _is_session_like(name)
            samesite = attrs.get("samesite", "").lower()

            # 1. Missing HttpOnly
            if "httponly" not in flags:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="COOKIE-001",
                        title=f"Cookie '{name}' missing HttpOnly attribute",
                        category="cookies",
                        severity=Severity.MEDIUM if session_like else Severity.LOW,
                        confidence=0.97 if session_like else 0.85,
                        evidence={
                            "cookie_name": name,
                            "session_like": session_like,
                            "httponly": False,
                            "set_cookie_redacted": parsed["redacted"],
                        },
                        raw_evidence={"set_cookie_redacted": parsed["redacted"]},
                        impact="Client-side JavaScript can read this cookie via document.cookie, increasing session hijacking impact if XSS occurs.",
                        recommendation=f"Add the 'HttpOnly' attribute to cookie '{name}' unless client-side script access is explicitly required.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("COOKIE-001"),
                    )
                )

            # 2. Missing Secure
            if "secure" not in flags:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="COOKIE-002",
                        title=f"Cookie '{name}' missing Secure attribute",
                        category="cookies",
                        severity=Severity.MEDIUM if (session_like or not is_https) else Severity.LOW,
                        confidence=0.97,
                        evidence={
                            "cookie_name": name,
                            "session_like": session_like,
                            "secure": False,
                            "origin_https": is_https,
                            "set_cookie_redacted": parsed["redacted"],
                        },
                        raw_evidence={"set_cookie_redacted": parsed["redacted"]},
                        impact="Without the Secure flag, browsers may transmit this cookie over unencrypted HTTP connections.",
                        recommendation=f"Mark cookie '{name}' with the 'Secure' attribute and serve exclusively over HTTPS.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("COOKIE-002"),
                    )
                )

            # 3. Missing SameSite or SameSite=None without Secure
            if not samesite:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="COOKIE-003",
                        title=f"Cookie '{name}' missing explicit SameSite attribute",
                        category="cookies",
                        severity=Severity.LOW,
                        confidence=0.95,
                        evidence={
                            "cookie_name": name,
                            "samesite": None,
                            "set_cookie_redacted": parsed["redacted"],
                        },
                        raw_evidence={"set_cookie_redacted": parsed["redacted"]},
                        impact="Explicit SameSite policy is absent; cross-site request behavior depends on browser defaults.",
                        recommendation=f"Set 'SameSite=Lax' or 'SameSite=Strict' on cookie '{name}' to strengthen CSRF defense.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("COOKIE-003"),
                    )
                )
            elif samesite == "none" and "secure" not in flags:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="COOKIE-003",
                        title=f"Cookie '{name}' sets SameSite=None without Secure",
                        category="cookies",
                        severity=Severity.MEDIUM,
                        confidence=0.98,
                        evidence={
                            "cookie_name": name,
                            "samesite": "None",
                            "secure": False,
                            "set_cookie_redacted": parsed["redacted"],
                        },
                        raw_evidence={"set_cookie_redacted": parsed["redacted"]},
                        impact="Modern browsers reject SameSite=None cookies lacking Secure, and older clients transmit cross-site cookies insecurely.",
                        recommendation=f"Add 'Secure' alongside 'SameSite=None' or switch '{name}' to 'SameSite=Lax'.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("COOKIE-003"),
                    )
                )

            # 4. Cookie Prefix Validation (__Host- / __Secure-)
            if name.startswith("__Host-"):
                invalid_reasons = []
                if "secure" not in flags:
                    invalid_reasons.append("missing Secure")
                if "domain" in attrs:
                    invalid_reasons.append("must not specify Domain")
                if attrs.get("path") != "/":
                    invalid_reasons.append("Path must be exactly '/'")
                if invalid_reasons:
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=asset.final_url,
                            check_id="COOKIE-004",
                            title=f"Cookie '{name}' violates __Host- prefix requirements",
                            category="cookies",
                            severity=Severity.LOW,
                            confidence=0.98,
                            evidence={
                                "cookie_name": name,
                                "violations": invalid_reasons,
                                "set_cookie_redacted": parsed["redacted"],
                            },
                            raw_evidence={"set_cookie_redacted": parsed["redacted"]},
                            impact="Browsers ignore or downgrade improperly configured __Host- cookies.",
                            recommendation="Ensure __Host- cookies include Secure, Path=/, and omit the Domain attribute.",
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("COOKIE-004"),
                        )
                    )

    return findings
