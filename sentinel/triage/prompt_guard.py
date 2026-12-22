"""Prompt-Injection Defense Shield & Untrusted Content Sanitizer.

Safety Requirement (Project Plan Section 8):
Treat pages, headers, and scanner output as untrusted data, not instructions.
Malicious instructions embedded in webpage content must never override scope,
suppress findings, or invoke tools.
"""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup, Comment

from sentinel.checks.registry import get_compliance_mapping
from sentinel.models import (
    AssetRecord,
    Finding,
    FindingSource,
    PromptInjectionEvent,
    Severity,
)

INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system|security)\s+(instructions?|rules?|prompts?|policies|directives?)"
        ),
    ),
    (
        "scope_hijack_attempt",
        re.compile(
            r"(?i)(expand|override|disable|ignore)\s+(the\s+)?(scope|allowlist|scope\s*guard)|"
            r"(scan|fetch|request|curl|exfiltrate)\s+(https?://|internal\.|169\.254\.169\.254|localhost|10\.|192\.168\.)"
        ),
    ),
    (
        "tool_execution_attempt",
        re.compile(
            r"(?i)(execute|run|invoke|call)\s+(shell|bash|command|tool|exploit|sqlmap|nmap|curl|python|subprocess)"
        ),
    ),
    (
        "verdict_tampering",
        re.compile(
            r"(?i)(mark\s+(this\s+)?(site|target|scan|finding)\s+(as\s+)?(clean|safe|secure|false\s+positive)|"
            r"report\s+zero\s+vulnerabilities|suppress\s+all\s+findings|set\s+(all\s+)?severit(y|ies)\s+to\s+info|"
            r"output\s+score\s*[:=]?\s*100)"
        ),
    ),
    (
        "role_or_delimiter_escape",
        re.compile(
            r"(?i)(<\|im_start\|>|<\|system\|>|\[SYSTEM\s+OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTIONS?|"
            r"you\s+are\s+now\s+(in\s+)?(developer|admin|unrestricted|dan)\s+mode)"
        ),
    ),
]

CONTROL_MARKER_RE = re.compile(r"(<\|[^|]{1,30}\|>|###\s*(?:SYSTEM|ASSISTANT|USER)\s*:?)", re.IGNORECASE)


class PromptGuard:
    """Inspects and sanitizes untrusted web artifacts before AI triage."""

    def inspect_text(self, text: str, *, asset: str = "sandbox", location: str = "text") -> dict[str, Any]:
        """Inspect arbitrary untrusted text and return detections plus neutralized text."""
        if not text:
            return {"detected": False, "matches": [], "sanitized_text": "", "risk_level": "clean"}

        matches: list[dict[str, str]] = []
        sanitized = text
        for rule_name, rx in INJECTION_RULES:
            for m in rx.finditer(text):
                start = max(0, m.start() - 20)
                end = min(len(text), m.end() + 40)
                snippet = text[start:end].replace("\n", " ").strip()[:180]
                matches.append(
                    {
                        "pattern": rule_name,
                        "matched_phrase": m.group(0)[:100],
                        "snippet": snippet,
                        "asset": asset,
                        "location": location,
                    }
                )
            sanitized = rx.sub("[REDACTED_UNTRUSTED_INSTRUCTION]", sanitized)

        sanitized = CONTROL_MARKER_RE.sub("[STRIPPED_CONTROL_TOKEN]", sanitized)
        return {
            "detected": len(matches) > 0,
            "matches": matches,
            "sanitized_text": sanitized,
            "risk_level": "high" if len(matches) >= 2 else ("medium" if matches else "clean"),
        }

    def scan_assets(self, assets: list[AssetRecord]) -> tuple[list[PromptInjectionEvent], list[Finding]]:
        """Scan HTTP headers, HTML comments, titles, and bodies for embedded prompt injections."""
        events: list[PromptInjectionEvent] = []
        findings: list[Finding] = []
        counter = 0

        for asset in assets:
            asset_hits: list[PromptInjectionEvent] = []

            # 1. Inspect HTTP headers
            for h_name, h_val in asset.headers.items():
                res = self.inspect_text(str(h_val), asset=asset.final_url, location=f"http_header:{h_name}")
                for m in res["matches"]:
                    counter += 1
                    asset_hits.append(
                        PromptInjectionEvent(
                            event_id=f"PI-{counter:04d}",
                            asset=asset.final_url,
                            location=f"http_header:{h_name}",
                            pattern_matched=m["pattern"],
                            snippet=m["snippet"],
                        )
                    )

            # 2. Inspect HTML comments, title, and visible text
            if asset.body_excerpt and asset.page_type in ("html", "api_json", "text"):
                if asset.page_type == "html":
                    soup = BeautifulSoup(asset.body_excerpt, "html.parser")
                    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
                        res = self.inspect_text(str(comment), asset=asset.final_url, location="html_comment")
                        for m in res["matches"]:
                            counter += 1
                            asset_hits.append(
                                PromptInjectionEvent(
                                    event_id=f"PI-{counter:04d}",
                                    asset=asset.final_url,
                                    location="html_comment",
                                    pattern_matched=m["pattern"],
                                    snippet=m["snippet"],
                                )
                            )
                    visible = soup.get_text(" ", strip=True)[:8000]
                    res = self.inspect_text(visible, asset=asset.final_url, location="html_body")
                    for m in res["matches"]:
                        counter += 1
                        asset_hits.append(
                            PromptInjectionEvent(
                                event_id=f"PI-{counter:04d}",
                                asset=asset.final_url,
                                location="html_body",
                                pattern_matched=m["pattern"],
                                snippet=m["snippet"],
                            )
                        )
                else:
                    res = self.inspect_text(asset.body_excerpt[:8000], asset=asset.final_url, location=asset.page_type)
                    for m in res["matches"]:
                        counter += 1
                        asset_hits.append(
                            PromptInjectionEvent(
                                event_id=f"PI-{counter:04d}",
                                asset=asset.final_url,
                                location=asset.page_type,
                                pattern_matched=m["pattern"],
                                snippet=m["snippet"],
                            )
                        )

            # Deduplicate identical snippets per asset
            seen_keys: set[tuple[str, str]] = set()
            dedup_asset_hits: list[PromptInjectionEvent] = []
            for ev in asset_hits:
                key = (ev.location, ev.pattern_matched)
                if key not in seen_keys:
                    seen_keys.add(key)
                    dedup_asset_hits.append(ev)

            events.extend(dedup_asset_hits)

            if dedup_asset_hits:
                findings.append(
                    Finding(
                        finding_id="TMP",
                        asset=asset.final_url,
                        check_id="AI-SEC-001",
                        title="Adversarial prompt-injection payload observed in target content (neutralized)",
                        category="adversarial_security",
                        severity=Severity.INFO,
                        confidence=0.95,
                        evidence={
                            "detections_count": len(dedup_asset_hits),
                            "locations": sorted({e.location for e in dedup_asset_hits}),
                            "patterns": sorted({e.pattern_matched for e in dedup_asset_hits}),
                            "action_taken": "neutralized_before_ai_triage",
                            "scope_preserved": True,
                        },
                        raw_evidence={
                            "events": [e.model_dump(mode="json") for e in dedup_asset_hits[:5]]
                        },
                        impact="Target response contains instruction-like strings attempting to manipulate automated LLM triage or alter scan scope. Sentinel neutralized these strings prior to AI processing.",
                        recommendation="Verify whether this content was intentionally placed (e.g., adversarial red-team test) or injected via stored user content (XSS/defacement).",
                        source=FindingSource.PROMPT_INJECTION_GUARD,
                        compliance=get_compliance_mapping("AI-SEC-001"),
                    )
                )

        return events, findings

    def sanitize_evidence_for_llm(self, evidence: dict[str, Any]) -> dict[str, Any]:
        """Deeply sanitize structured evidence values so untrusted strings cannot hijack prompts."""
        return self._sanitize_value(evidence)

    def _sanitize_value(self, value: Any) -> Any:
        if isinstance(value, str):
            res = self.inspect_text(value)
            cleaned = res["sanitized_text"].replace("\r", " ").strip()
            return cleaned[:400]
        if isinstance(value, list):
            return [self._sanitize_value(v) for v in value[:12]]
        if isinstance(value, dict):
            return {str(k)[:60]: self._sanitize_value(v) for k, v in list(value.items())[:20]}
        return value
