"""Deterministic passive HTML/DOM, SRI, form hygiene, and public metadata checks."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup, Comment

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import AssetRecord, Finding, FindingSource, Severity

SECRET_COMMENT_PATTERNS = [
    ("potential_api_key_or_token", re.compile(r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|bearer\s+[a-z0-9\-_.]{12,})\s*[:=]\s*['\"]?[a-z0-9_\-]{8,}")),
    ("hardcoded_password_hint", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{4,}")),
    ("aws_key_pattern", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("internal_debug_leak", re.compile(r"(?i)(traceback \(most recent call last\)|sqlstate\[|debug_mode\s*=\s*true|internal\s+admin\s+credentials)")),
]

CSRF_FIELD_HINTS = ("csrf", "xsrf", "_token", "authenticity_token", "nonce", "__requestverificationtoken")
SENSITIVE_ROBOTS_PATHS = ("/admin", "/backup", "/.env", "/internal", "/debug", "/private", "/secret", "/config", "/staging", "/db")
_MULTIPART_TLDS = frozenset({"co", "com", "net", "org", "ac", "gov", "edu", "ne", "or"})
_GENERIC_BRAND_TOKENS = frozenset({
    "cdn",
    "static",
    "assets",
    "asset",
    "img",
    "images",
    "image",
    "media",
    "app",
    "api",
    "web",
    "site",
    "shop",
    "store",
    "test",
    "example",
    "demo",
    "cloud",
    "localhost",
    "local",
    "ssl",
    "edge",
    "fast",
    "content",
    "files",
    "data",
})


def _extract_sld(host: str) -> str | None:
    cleaned = host.lower().strip().rstrip(".")
    if not cleaned or "." not in cleaned:
        return None
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
        return None
    except ValueError:
        pass
    labels = cleaned.split(".")
    if len(labels) >= 3 and labels[-2] in _MULTIPART_TLDS and len(labels[-1]) <= 3:
        return labels[-3]
    return labels[-2]


def _is_sibling_or_first_party_host(page_host: str, resource_host: str) -> bool:
    """Return True if resource_host is the same domain, subdomain, or sibling brand CDN."""
    p = page_host.lower().strip().rstrip(".")
    r = resource_host.lower().strip().rstrip(".")
    if not p or not r:
        return False
    if p == r or r.endswith(f".{p}") or p.endswith(f".{r}"):
        return True

    p_sld = _extract_sld(p)
    r_sld = _extract_sld(r)
    if not p_sld or not r_sld:
        return False

    if p_sld in _GENERIC_BRAND_TOKENS or r_sld in _GENERIC_BRAND_TOKENS:
        return False
    if p_sld == r_sld:
        return True

    # Handle my<brand> patterns (e.g., store.myshopify.com <-> cdn.shopify.com)
    if p_sld.startswith("my") and len(p_sld) > 5 and p_sld[2:] == r_sld:
        return True
    if r_sld.startswith("my") and len(r_sld) > 5 and r_sld[2:] == p_sld:
        return True

    # Handle hyphenated sibling brand CDNs (e.g., www.amazon.in <-> m.media-amazon.com)
    p_tokens = {tok for tok in p_sld.split("-") if len(tok) >= 4 and tok not in _GENERIC_BRAND_TOKENS}
    r_tokens = {tok for tok in r_sld.split("-") if len(tok) >= 4 and tok not in _GENERIC_BRAND_TOKENS}
    if p_sld in r_tokens or r_sld in p_tokens:
        return True
    return bool(p_tokens & r_tokens)


def _redact_comment_leak(label: str, snippet: str) -> str:
    """Strictly redact sensitive values in HTML comment matches (never leak raw secrets)."""
    if label == "aws_key_pattern":
        if len(snippet) <= 8:
            return "<redacted>"
        return f"{snippet[:4]}****{snippet[-2:]}"
    if label in ("hardcoded_password_hint", "potential_api_key_or_token"):
        sep_match = re.search(r"[:=]", snippet)
        if sep_match:
            key_name = snippet[: sep_match.start()].strip()
            sep = sep_match.group(0)
            val = snippet[sep_match.end() :].strip().strip("'\"")
            return f"{key_name}{sep}<redacted:{len(val)}chars>"
        # Handle 'bearer <token>' style without = or :
        parts = snippet.split(None, 1)
        if len(parts) == 2:
            return f"{parts[0]} <redacted:{len(parts[1])}chars>"
        return "<redacted>"
    # internal_debug_leak: preserve non-secret signature label only
    return snippet[:32] + ("...[truncated]" if len(snippet) > 32 else "")


def run_content_dom_checks(
    assets: list[AssetRecord],
    *,
    robots_txt: str | None = None,
    security_txt: dict | None = None,
    origin_url: str = "",
) -> list[Finding]:
    """Analyze HTML structure, external resource integrity, forms, comments, and well-known files."""
    findings: list[Finding] = []

    for asset in assets:
        if asset.page_type != "html" or not asset.body_excerpt or asset.status_code is None:
            continue

        soup = BeautifulSoup(asset.body_excerpt, "html.parser")
        parsed_page = urlparse(asset.final_url)
        page_is_https = parsed_page.scheme == "https"
        page_host = (parsed_page.hostname or "").lower()

        # 1. Mixed content (HTTP subresources on HTTPS pages)
        if page_is_https:
            mixed_refs: list[dict[str, str]] = []
            for tag, attr in (("script", "src"), ("link", "href"), ("iframe", "src"), ("img", "src")):
                for el in soup.find_all(tag):
                    val = (el.get(attr) or "").strip()
                    if val.lower().startswith("http://"):
                        mixed_refs.append({"tag": tag, "url": val[:200]})
            if mixed_refs:
                active_mixed = any(r["tag"] in ("script", "link", "iframe") for r in mixed_refs)
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="DOM-001",
                        title="Insecure HTTP resource references (mixed content) on HTTPS page",
                        category="content_dom",
                        severity=Severity.HIGH if active_mixed else Severity.LOW,
                        confidence=0.97,
                        evidence={
                            "mixed_resources_count": len(mixed_refs),
                            "active_mixed_content": active_mixed,
                            "samples": mixed_refs[:5],
                        },
                        raw_evidence={"mixed_resources": mixed_refs[:10]},
                        impact="Loading active scripts/styles/frames over plaintext HTTP allows network attackers to tamper with the page despite HTTPS.",
                        recommendation="Serve all subresources over HTTPS (or host them locally on the same origin).",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("DOM-001"),
                    )
                )

        # 2. Missing Subresource Integrity (SRI) on external scripts/stylesheets
        third_party_missing_sri: list[str] = []
        sibling_missing_sri: list[str] = []
        for script in soup.find_all("script", src=True):
            src = urljoin(asset.final_url, (script.get("src") or "").strip())
            src_host = (urlparse(src).hostname or "").lower()
            if src_host and src_host != page_host and not script.get("integrity"):
                if _is_sibling_or_first_party_host(page_host, src_host):
                    sibling_missing_sri.append(src[:200])
                else:
                    third_party_missing_sri.append(src[:200])
        for link in soup.find_all("link", href=True):
            rels = [r.lower() for r in (link.get("rel") or [])]
            if "stylesheet" in rels:
                href = urljoin(asset.final_url, (link.get("href") or "").strip())
                href_host = (urlparse(href).hostname or "").strip().lower()
                if href_host and href_host != page_host and not link.get("integrity"):
                    if _is_sibling_or_first_party_host(page_host, href_host):
                        sibling_missing_sri.append(href[:200])
                    else:
                        third_party_missing_sri.append(href[:200])

        if third_party_missing_sri:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="DOM-002",
                    title="Third-party script or stylesheet loaded without Subresource Integrity (SRI)",
                    category="content_dom",
                    severity=Severity.LOW,
                    confidence=0.95,
                    evidence={
                        "missing_sri_count": len(third_party_missing_sri),
                        "sibling_cdn_count": len(sibling_missing_sri),
                        "sibling_cdn_only": False,
                        "external_resources": third_party_missing_sri[:5],
                    },
                    raw_evidence={
                        "external_resources_without_sri": third_party_missing_sri[:10],
                        "sibling_cdn_without_sri": sibling_missing_sri[:10],
                    },
                    impact="If an external CDN is compromised, tampered script or stylesheet code would execute without integrity verification.",
                    recommendation="Add cryptographic 'integrity=\"sha384-...\"' and 'crossorigin=\"anonymous\"' attributes to third-party scripts/styles, or self-host static assets.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("DOM-002"),
                )
            )
        if sibling_missing_sri:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="DOM-002",
                    title="First-party or sibling CDN script/stylesheet loaded without Subresource Integrity (SRI)",
                    category="content_dom",
                    severity=Severity.INFO,
                    confidence=0.85,
                    evidence={
                        "missing_sri_count": len(sibling_missing_sri),
                        "sibling_cdn_only": True,
                        "external_resources": sibling_missing_sri[:5],
                    },
                    raw_evidence={"sibling_cdn_without_sri": sibling_missing_sri[:10]},
                    impact="First-party or brand-owned CDN assets carry lower third-party supply-chain risk than unknown external origins, though SRI adds defense in depth.",
                    recommendation="Where static asset URLs are immutable and versioned, consider adding 'integrity=\"sha384-...\"' and 'crossorigin=\"anonymous\"'.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("DOM-002"),
                )
            )

        # 3. Form inspection: insecure action & missing CSRF token heuristic
        for form in soup.find_all("form"):
            action_raw = (form.get("action") or "").strip()
            resolved_action = urljoin(asset.final_url, action_raw) if action_raw else asset.final_url
            method = (form.get("method") or "get").strip().lower()
            has_password = bool(form.find("input", {"type": re.compile(r"^password$", re.I)}))

            if resolved_action.lower().startswith("http://") and (page_is_https or has_password):
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="DOM-003",
                        title="Form submits sensitive or password data over plaintext HTTP",
                        category="content_dom",
                        severity=Severity.HIGH if has_password else Severity.MEDIUM,
                        confidence=0.96,
                        evidence={
                            "form_action": resolved_action,
                            "method": method,
                            "contains_password_field": has_password,
                        },
                        raw_evidence={"form_action": resolved_action, "method": method},
                        impact="Form submissions over HTTP expose credentials and user data in cleartext.",
                        recommendation="Ensure all form actions submit exclusively to HTTPS endpoints.",
                        source=FindingSource.DETERMINISTIC_CHECK,
                        compliance=get_compliance_mapping("DOM-003"),
                    )
                )

            if method == "post":
                hidden_inputs = form.find_all("input", {"type": re.compile(r"^hidden$", re.I)})
                has_csrf = any(
                    any(hint in ((inp.get("name") or "") + " " + (inp.get("id") or "")).lower() for hint in CSRF_FIELD_HINTS)
                    for inp in hidden_inputs
                )
                if not has_csrf:
                    findings.append(
                        Finding(
                            finding_id="TMP",
                            asset=asset.final_url,
                            check_id="DOM-004",
                            title="HTML POST form without observable hidden anti-CSRF token",
                            category="content_dom",
                            severity=Severity.MEDIUM if has_password else Severity.LOW,
                            confidence=0.68,
                            reproducibility="manual_verification",
                            evidence={
                                "form_action": resolved_action,
                                "method": "POST",
                                "hidden_inputs_checked": len(hidden_inputs),
                                "csrf_token_observed": False,
                            },
                            raw_evidence={"form_action": resolved_action, "hidden_count": len(hidden_inputs)},
                            impact="If the application does not enforce SameSite cookies or custom header CSRF defenses, state-changing forms may be susceptible to CSRF.",
                            recommendation="Verify server-side CSRF protection (synchronizer token, SameSite=Strict/Lax, or Origin/Referer verification).",
                            source=FindingSource.DETERMINISTIC_CHECK,
                            compliance=get_compliance_mapping("DOM-004"),
                        )
                    )

        # 4. External target="_blank" without rel="noopener"
        unsafe_blank_links: list[str] = []
        for a in soup.find_all("a", target="_blank", href=True):
            raw_href = (a.get("href") or "").strip()
            if raw_href.lower().startswith(("mailto:", "tel:", "javascript:", "data:")):
                continue
            href = urljoin(asset.final_url, raw_href)
            parsed_href = urlparse(href)
            if parsed_href.scheme not in ("http", "https"):
                continue
            href_host = (parsed_href.hostname or "").lower()
            if href_host and href_host != page_host:
                rels = {r.lower() for r in (a.get("rel") or [])}
                if "noopener" not in rels and "noreferrer" not in rels:
                    unsafe_blank_links.append(href[:160])
        if unsafe_blank_links:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="DOM-005",
                    title="External target=\"_blank\" link missing rel=\"noopener\"",
                    category="content_dom",
                    severity=Severity.INFO,
                    confidence=0.94,
                    evidence={
                        "count": len(unsafe_blank_links),
                        "samples": unsafe_blank_links[:4],
                    },
                    raw_evidence={"unsafe_blank_links": unsafe_blank_links[:8]},
                    impact="Older browsers may expose window.opener to external tabs opened with target=\"_blank\".",
                    recommendation="Add rel=\"noopener noreferrer\" to external links using target=\"_blank\".",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("DOM-005"),
                )
            )

        # 5. Sensitive comments or leaked secrets in HTML source
        comment_texts = [str(c) for c in soup.find_all(string=lambda t: isinstance(t, Comment))]
        leaks: list[dict[str, str]] = []
        for comment in comment_texts:
            for label, rx in SECRET_COMMENT_PATTERNS:
                m = rx.search(comment)
                if m:
                    # Data minimization: strictly mask secrets and values after delimiters
                    redacted = _redact_comment_leak(label, m.group(0))
                    leaks.append({"pattern": label, "redacted_match": redacted})
        if leaks:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=asset.final_url,
                    check_id="INFO-003",
                    title="Potential sensitive credential or debug artifact exposed in HTML comment",
                    category="info_disclosure",
                    severity=Severity.HIGH,
                    confidence=0.86,
                    evidence={"leak_count": len(leaks), "matches": leaks[:5]},
                    raw_evidence={"redacted_matches": leaks[:5]},
                    impact="HTML comments are delivered to every visitor; leaked keys, passwords, or debug notes can directly compromise accounts or infrastructure.",
                    recommendation="Remove sensitive comments and debug traces from production templates and rotate any exposed credentials.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("INFO-003"),
                )
            )

    # 6. RFC 9116 /.well-known/security.txt check
    if security_txt and security_txt.get("status_code") != 200:
        findings.append(
            Finding(
                finding_id="TMP",
                asset=security_txt.get("url") or origin_url,
                check_id="INFO-004",
                title="Vulnerability disclosure policy (/.well-known/security.txt) not found",
                category="info_disclosure",
                severity=Severity.INFO,
                confidence=0.95,
                evidence={
                    "url": security_txt.get("url"),
                    "status_code": security_txt.get("status_code"),
                },
                raw_evidence=security_txt,
                impact="Security researchers lack a standardized, verifiable contact channel to report vulnerabilities responsibly.",
                recommendation="Publish an RFC 9116 compliant /.well-known/security.txt with Contact, Expires, and Canonical fields.",
                source=FindingSource.DETERMINISTIC_CHECK,
                compliance=get_compliance_mapping("INFO-004"),
            )
        )

    # 7. Passive robots.txt sensitive path hints
    if robots_txt:
        interesting = []
        for line in robots_txt.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("disallow:"):
                path_val = stripped.split(":", 1)[1].strip()
                if any(path_val.lower().startswith(k) for k in SENSITIVE_ROBOTS_PATHS):
                    interesting.append(path_val)
        if interesting:
            findings.append(
                Finding(
                    finding_id="TMP",
                    asset=f"{origin_url.rstrip('/')}/robots.txt" if origin_url else "/robots.txt",
                    check_id="INFO-005",
                    title="Potentially sensitive administrative or internal paths listed in robots.txt",
                    category="info_disclosure",
                    severity=Severity.INFO,
                    confidence=0.88,
                    evidence={"disallowed_sensitive_paths": sorted(set(interesting))[:10]},
                    raw_evidence={"disallowed_sensitive_paths": sorted(set(interesting))[:10]},
                    impact="robots.txt is public and acts as a reconnaissance map; listing sensitive routes does not provide access control.",
                    recommendation="Enforce authentication/IP allowlists on sensitive routes rather than relying on robots.txt obscurity.",
                    source=FindingSource.DETERMINISTIC_CHECK,
                    compliance=get_compliance_mapping("INFO-005"),
                )
            )

    return findings
