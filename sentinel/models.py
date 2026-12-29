"""Canonical Pydantic data models for Sentinel.

Every stage of the constrained Sentinel pipeline shares these strict schemas so
that raw deterministic evidence is always preserved and never overwritten by AI.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator


def utc_now() -> datetime:
    return datetime.now(UTC)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SEVERITY_PENALTY: dict[Severity, float] = {
    Severity.CRITICAL: 22.0,
    Severity.HIGH: 14.0,
    Severity.MEDIUM: 7.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.5,
}


class ReviewStatus(StrEnum):
    NEEDS_REVIEW = "needs_review"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    REMEDIATED = "remediated"


class FindingSource(StrEnum):
    DETERMINISTIC_CHECK = "deterministic_check"
    OWASP_ZAP_BASELINE = "owasp_zap_baseline"
    PROMPT_INJECTION_GUARD = "prompt_injection_guard"


class UncertaintyLabel(StrEnum):
    LOW_UNCERTAINTY = "low_uncertainty"
    MODERATE_UNCERTAINTY = "moderate_uncertainty"
    HIGH_UNCERTAINTY_NEEDS_REVIEW = "high_uncertainty_needs_review"


class PipelineStage(StrEnum):
    INITIALIZE = "initialize"
    SCOPE_GUARD = "scope_guard"
    DISCOVER = "discover"
    INSPECT = "inspect"
    NORMALIZE = "normalize"
    PROMPT_SANITIZE = "prompt_sanitize"
    AI_TRIAGE = "ai_triage"
    VALIDATE = "validate"
    REPORT = "report"


ALL_SCAN_MODULES: tuple[str, ...] = (
    "tls_crypto",
    "headers_csp",
    "cookies_cors",
    "tech_supply_chain",
    "sensitive_exposure",
    "api_surface",
    "dns_email_infra",
    "content_secrets",
)

SCAN_MODULES: list[dict[str, Any]] = [
    {
        "id": "tls_crypto",
        "name": "TLS & Cryptographic Posture",
        "category": "Transport Security",
        "description": "Evaluates HTTPS enforcement, TLS protocol version, cipher suite, X.509 certificate validity/expiry, public key algorithm & bit strength, signature hash, ALPN negotiation, and composite TLS grade.",
        "checks": ["TLS-001", "TLS-002", "TLS-003", "TLS-004", "TLS-005", "TLS-006"],
        "default_profiles": ["passive_quick", "passive_standard", "strict_compliance", "lab_controlled", "deep_scan"],
        "destructive": False,
    },
    {
        "id": "headers_csp",
        "name": "HTTP Security Headers & Deep CSP AST",
        "category": "Browser Defense",
        "description": "Audits HSTS, clickjacking defenses, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control, and parses Content-Security-Policy directives via AST inspection.",
        "checks": [
            "WEB-HEADER-001",
            "WEB-HEADER-002",
            "WEB-HEADER-003",
            "WEB-HEADER-004",
            "WEB-HEADER-005",
            "WEB-HEADER-006",
            "WEB-HEADER-007",
            "WEB-HEADER-008",
        ],
        "default_profiles": ["passive_quick", "passive_standard", "strict_compliance", "lab_controlled", "deep_scan"],
        "destructive": False,
    },
    {
        "id": "cookies_cors",
        "name": "Session Cookies, Redirects & CORS Probes",
        "category": "Session & Access",
        "description": "Checks HttpOnly/Secure/SameSite/__Host-/__Secure- cookie attributes (values redacted), out-of-scope or protocol-downgrade redirects, and passive CORS origin reflection policies.",
        "checks": ["COOKIE-001", "COOKIE-002", "COOKIE-003", "COOKIE-004", "REDIR-001", "REDIR-002", "REDIR-003", "CORS-001", "CORS-002"],
        "default_profiles": ["passive_quick", "passive_standard", "strict_compliance", "lab_controlled", "deep_scan"],
        "destructive": False,
    },
    {
        "id": "tech_supply_chain",
        "name": "Tech Stack, WAF/CDN, JS Secrets & DOM Sinks",
        "category": "Supply Chain & Intel",
        "description": "Fingerprints web servers, frameworks, WAF/CDN edges, and outdated JS libraries; inspects bounded first-party JS bundles for redacted secrets, internal route strings, and risky DOM sinks.",
        "checks": ["TECH-001", "TECH-002", "TECH-003", "TECH-004"],
        "default_profiles": ["passive_standard", "strict_compliance", "lab_controlled", "deep_scan"],
        "destructive": False,
    },
    {
        "id": "sensitive_exposure",
        "name": "Exposed Files & Diagnostic Artifacts",
        "category": "Exposure Hygiene",
        "description": "Signature-verified, read-only probes for exposed .git/HEAD, .env (values redacted), actuator/debug endpoints, JS source maps, .DS_Store/directory listings, and OIDC/JWKS metadata — eliminating SPA HTML 200 false positives.",
        "checks": ["EXPOSURE-001", "EXPOSURE-002", "EXPOSURE-003", "EXPOSURE-004", "EXPOSURE-005", "EXPOSURE-006"],
        "default_profiles": ["deep_scan"],
        "destructive": False,
    },
    {
        "id": "api_surface",
        "name": "API Surface, OpenAPI & GraphQL Probes",
        "category": "API Security",
        "description": "Read-only OPTIONS method audit, passive CORS reflection & null-origin tests, signature-verified OpenAPI/Swagger discovery, GET GraphQL __typename probe, verbose error headers, and rate-limit posture.",
        "checks": ["API-001", "API-002", "API-003", "API-004", "API-005", "API-006"],
        "default_profiles": ["api_surface", "deep_scan"],
        "destructive": False,
    },
    {
        "id": "dns_email_infra",
        "name": "DNS Email Auth & CT Subdomains",
        "category": "Infrastructure & Trust",
        "description": "Inspects SPF (including permissive +all/?all), DMARC enforcement, CAA, DNSSEC (DNSKEY/DS), MTA-STS, MX/NS records, and read-only Certificate Transparency (crt.sh) subdomain enumeration in Deep Scan mode.",
        "checks": ["DNS-001", "DNS-002", "DNS-003", "DNS-004", "DNS-005", "DNS-006"],
        "default_profiles": ["passive_quick", "passive_standard", "strict_compliance", "deep_scan"],
        "destructive": False,
    },
    {
        "id": "content_secrets",
        "name": "HTML/DOM Hygiene, SRI, Forms & Embedded Secrets",
        "category": "Client Hygiene",
        "description": "Checks mixed content, Subresource Integrity (SRI) on third-party scripts, insecure password forms, CSRF token heuristics, reverse tabnabbing, banner leakage, security.txt, and redacted HTML debug/secret leaks.",
        "checks": ["DOM-001", "DOM-002", "DOM-003", "DOM-004", "DOM-005", "INFO-001", "INFO-002", "INFO-003", "INFO-004", "INFO-005"],
        "default_profiles": ["passive_quick", "passive_standard", "strict_compliance", "lab_controlled", "deep_scan"],
        "destructive": False,
    },
]

VALID_SCAN_MODULE_IDS = frozenset(mod["id"] for mod in SCAN_MODULES)

DEFAULT_SCAN_MODULES: list[str] = [
    "tls_crypto",
    "headers_csp",
    "cookies_cors",
    "tech_supply_chain",
    "content_secrets",
    "dns_email_infra",
]


class ScopeConfig(BaseModel):
    """Explicit authorization and safety boundary for a Sentinel scan."""

    target_url: str = Field(..., description="Authorized starting URL (http or https).")
    allowed_domains: list[str] = Field(
        default_factory=list,
        description="Explicit domain allowlist. Defaults to target_url hostname.",
    )
    excluded_paths: list[str] = Field(
        default_factory=lambda: ["/logout", "/signout", "/delete"],
        description="Path prefixes excluded from discovery and inspection.",
    )
    allow_subdomains: bool = Field(default=False)
    allow_localhost: bool = Field(
        default=False,
        description="Must be explicitly enabled to scan controlled local test targets.",
    )
    profile: str = Field(default="passive_standard")
    max_pages: int = Field(default=25, ge=1, le=200)
    max_depth: int = Field(default=2, ge=0, le=5)
    max_requests: int = Field(default=60, ge=1, le=500)
    rate_limit_rps: float = Field(default=3.0, gt=0.1, le=100.0)
    concurrency: int = Field(default=3, ge=1, le=10)
    timeout_seconds: float = Field(default=8.0, gt=0.5, le=30.0)
    max_response_bytes: int = Field(default=2_097_152, ge=4096, le=10_485_760)
    follow_redirects: bool = Field(default=True)
    max_redirects: int = Field(default=5, ge=0, le=10)
    check_dns_posture: bool = Field(default=True)
    check_well_known: bool = Field(default=True)
    deep_scan: bool = Field(
        default=False,
        description="When True (or profile=='deep_scan'), executes all 8 modular security engines.",
    )
    scan_modules: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SCAN_MODULES),
        description="Modular security engine IDs permitted to execute for this scan.",
    )

    # Authorization audit fields
    written_authorization_confirmed: bool = Field(
        default=False,
        description="Mandatory confirmation that written authorization exists for the target.",
    )
    engagement_id: str = Field(default="LOCAL-LAB-EVAL")
    operator: str = Field(default="Subhadeep Chowdhury")
    approver: str = Field(default="Authorized Engagement Lead")
    authorization_reference: str = Field(default="Written RoE / Controlled Local Lab")
    enable_ai_triage: bool = Field(default=True)
    llm_provider_override: str | None = Field(default=None)

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        cleaned = value.strip()
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("target_url must be a valid http:// or https:// URL")
        return cleaned

    def effective_allowed_domains(self) -> list[str]:
        if self.allowed_domains:
            return [d.strip().lower().rstrip(".") for d in self.allowed_domains if d.strip()]
        host = (urlparse(self.target_url).hostname or "").lower().rstrip(".")
        return [host] if host else []

    def effective_scan_modules(self) -> list[str]:
        """Resolve active scan modules; deep_scan automatically enables all 8 engines."""
        if self.profile == "deep_scan" or self.deep_scan:
            return list(ALL_SCAN_MODULES)
        valid = set(ALL_SCAN_MODULES)
        selected: list[str] = []
        for mod in self.scan_modules:
            if mod in valid and mod not in selected:
                selected.append(mod)
        return selected or list(DEFAULT_SCAN_MODULES)


class RedirectHop(BaseModel):
    """Single observed HTTP redirect hop."""

    source_url: str
    target_url: str
    status_code: int
    blocked: bool = False
    block_reason: str | None = None
    protocol_downgrade: bool = False


class TLSInfo(BaseModel):
    """Deterministic TLS/SSL handshake and certificate metadata."""

    host: str
    port: int = 443
    https_enabled: bool = False
    protocol_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    cert_subject: dict[str, str] = Field(default_factory=dict)
    cert_issuer: dict[str, str] = Field(default_factory=dict)
    san_hosts: list[str] = Field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_until_expiry: int | None = None
    verified: bool | None = None
    error: str | None = None
    http_redirects_to_https: bool | None = None
    http_redirect_target: str | None = None
    key_algorithm: str | None = None
    key_bits: int | None = None
    signature_algorithm: str | None = None
    alpn_protocol: str | None = None
    tls_grade: str | None = None


class TechFingerprint(BaseModel):
    """Detected server, framework, CDN/WAF, or client-side library fingerprint."""

    name: str
    category: str
    version: str | None = None
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    evidence: str = ""


class DeepIntel(BaseModel):
    """Aggregated non-destructive reconnaissance and deep-scan intelligence."""

    tech_stack: list[TechFingerprint] = Field(default_factory=list)
    waf_cdn: list[str] = Field(default_factory=list)
    js_endpoints: list[str] = Field(default_factory=list)
    js_bundles_inspected: int = 0
    source_maps_found: list[str] = Field(default_factory=list)
    api_docs_found: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    graphql_endpoints: list[str] = Field(default_factory=list)
    ct_subdomains: list[str] = Field(default_factory=list)
    modules_executed: list[str] = Field(default_factory=list)


class AssetRecord(BaseModel):
    """Observed in-scope web asset captured during bounded discovery."""

    url: str
    final_url: str
    status_code: int | None = None
    content_type: str = ""
    page_type: str = "unknown"
    depth: int = 0
    response_time_ms: float = 0.0
    response_bytes: int = 0
    truncated: bool = False
    headers: dict[str, str] = Field(default_factory=dict)
    set_cookies: list[str] = Field(default_factory=list)
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    links_discovered: int = 0
    external_scripts: list[str] = Field(default_factory=list)
    forms_count: int = 0
    title: str = ""
    error: str | None = None
    observed_at: datetime = Field(default_factory=utc_now)
    # Non-persisted raw body stored only temporarily during inspection
    body_excerpt: str = ""


class ComplianceMapping(BaseModel):
    """Cross-framework compliance mapping for every check."""

    owasp_top10_2025: str = "A02:2025 Security Misconfiguration"
    owasp_wstg: str = "WSTG-CONF-07"
    iso27001_2022: list[str] = Field(default_factory=lambda: ["A.8.9"])
    nist_csf_2: list[str] = Field(default_factory=lambda: ["PR.PS-01"])
    cwe_id: str = "CWE-693"


class AITriageAnnotation(BaseModel):
    """Strict schema for bounded AI-assisted triage output."""

    explanation: str
    contextual_impact: str
    remediation_steps: list[str] = Field(default_factory=list)
    uncertainty_label: UncertaintyLabel = UncertaintyLabel.LOW_UNCERTAINTY
    uncertainty_notes: str = ""
    cited_evidence_keys: list[str] = Field(default_factory=list)
    grounding_verified: bool = True
    grounding_issues: list[str] = Field(default_factory=list)
    severity_ceiling_respected: bool = True
    provider: str = "deterministic_baseline"
    model: str = "sentinel-evidence-rules-v1"
    latency_ms: float = 0.0


class Finding(BaseModel):
    """Canonical Sentinel Finding Schema (aligned with Project Plan Section 5)."""

    finding_id: str = Field(..., description="Stable sequential ID such as F-0001")
    asset: str = Field(..., description="Target URL/asset where evidence was observed")
    check_id: str = Field(..., description="Deterministic check identifier, e.g. WEB-HEADER-001")
    title: str
    category: str = "headers"
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)
    raw_evidence: dict[str, Any] = Field(default_factory=dict)
    impact: str
    recommendation: str
    status: ReviewStatus = ReviewStatus.NEEDS_REVIEW
    source: FindingSource = FindingSource.DETERMINISTIC_CHECK
    exposure: str = "public"
    reproducibility: str = "deterministic"
    fingerprint: str = ""
    compliance: ComplianceMapping = Field(default_factory=ComplianceMapping)
    ai_triage: AITriageAnnotation | None = None
    reviewer_notes: str = ""
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    observed_at: datetime = Field(default_factory=utc_now)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Return clean JSON dictionary matching Project Plan Section 5."""
        return self.model_dump(mode="json")


class PromptInjectionEvent(BaseModel):
    """Recorded untrusted prompt-injection attempt neutralized by PromptGuard."""

    event_id: str
    asset: str
    location: str  # "html_comment", "html_body", "http_header", "title", "zap_output"
    pattern_matched: str
    snippet: str
    action_taken: str = "neutralized_and_isolated"
    detected_at: datetime = Field(default_factory=utc_now)


class AuditEvent(BaseModel):
    """Immutable audit log record for scope decisions, stage transitions, and reviews."""

    timestamp: datetime = Field(default_factory=utc_now)
    stage: str
    event_type: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class StageMetric(BaseModel):
    """Timing and status telemetry for one pipeline stage."""

    stage: PipelineStage
    status: str = "completed"
    duration_ms: float = 0.0
    summary: str = ""


class PassedControl(BaseModel):
    """A security control verified as present/passing during passive assessment."""

    control_id: str
    title: str
    pillar: str
    detail: str


class PillarScore(BaseModel):
    """Score breakdown for one pillar of the 5-pillar passive security rubric."""

    id: str
    name: str
    score: float
    max_score: float
    percentage: float
    status: Literal["strong", "good", "needs_attention", "critical"]


class ScanSummary(BaseModel):
    """High-level metrics computed deterministically for a scan."""

    security_score: float = 100.0
    grade: str = "A+"
    total_findings: int = 0
    unique_issue_types: int = 0
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    assets_discovered: int = 0
    requests_sent: int = 0
    blocked_out_of_scope: int = 0
    prompt_injections_neutralized: int = 0
    ai_grounding_rate: float = 1.0
    compliance_frameworks: dict[str, dict[str, int]] = Field(default_factory=dict)
    passed_controls: list[PassedControl] = Field(default_factory=list)
    pillar_scores: list[PillarScore] = Field(default_factory=list)
    executive_summary: str = ""


class ScanRun(BaseModel):
    """Complete record of an authorized Sentinel security assessment."""

    scan_id: str
    created_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    status: str = "running"  # running | completed | failed | blocked
    scope: ScopeConfig
    tool_version: str = "1.0.0"
    ai_provider: str = "deterministic_baseline"
    ai_model: str = "sentinel-evidence-rules-v1"
    tls_info: TLSInfo | None = None
    dns_posture: dict[str, Any] = Field(default_factory=dict)
    deep_intel: DeepIntel = Field(default_factory=DeepIntel)
    assets: list[AssetRecord] = Field(default_factory=list)
    blocked_urls: list[dict[str, Any]] = Field(default_factory=list)
    redirect_graph: list[RedirectHop] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    prompt_injections: list[PromptInjectionEvent] = Field(default_factory=list)
    audit_logs: list[AuditEvent] = Field(default_factory=list)
    stage_metrics: list[StageMetric] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    error_message: str | None = None


class ScanDiffItem(BaseModel):
    """One finding delta between a baseline scan and a retest scan."""

    status: str  # resolved | new | persistent | regressed | improved
    fingerprint: str
    check_id: str
    title: str
    asset: str
    baseline_severity: str | None = None
    retest_severity: str | None = None
    baseline_finding_id: str | None = None
    retest_finding_id: str | None = None


class ScanDiff(BaseModel):
    """Retest comparison result between two scans."""

    baseline_scan_id: str
    retest_scan_id: str
    baseline_target: str
    retest_target: str
    baseline_score: float
    retest_score: float
    score_delta: float
    resolved_count: int
    new_count: int
    persistent_count: int
    regressed_count: int
    improved_count: int
    items: list[ScanDiffItem] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=utc_now)
