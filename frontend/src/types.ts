export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type ReviewStatus =
  | 'needs_review'
  | 'confirmed'
  | 'false_positive'
  | 'accepted_risk'
  | 'remediated'

export interface ComplianceMapping {
  owasp_top10_2025: string
  owasp_wstg: string
  iso27001_2022: string[]
  nist_csf_2: string[]
  cwe_id: string
}

export interface AITriageAnnotation {
  explanation: string
  contextual_impact: string
  remediation_steps: string[]
  uncertainty_label:
    | 'low_uncertainty'
    | 'moderate_uncertainty'
    | 'high_uncertainty_needs_review'
  uncertainty_notes: string
  cited_evidence_keys: string[]
  grounding_verified: boolean
  grounding_issues: string[]
  severity_ceiling_respected: boolean
  provider: string
  model: string
  latency_ms: number
}

export interface Finding {
  finding_id: string
  asset: string
  check_id: string
  title: string
  category: string
  severity: Severity
  confidence: number
  evidence: Record<string, unknown>
  raw_evidence: Record<string, unknown>
  impact: string
  recommendation: string
  status: ReviewStatus
  source: string
  exposure: string
  reproducibility: string
  fingerprint: string
  compliance: ComplianceMapping
  ai_triage: AITriageAnnotation | null
  reviewer_notes: string
  reviewed_by: string | null
  reviewed_at: string | null
  observed_at: string
}

export interface RedirectHop {
  source_url: string
  target_url: string
  status_code: number
  blocked: boolean
  block_reason: string | null
  protocol_downgrade: boolean
}

export interface AssetRecord {
  url: string
  final_url: string
  status_code: number | null
  content_type: string
  page_type: string
  depth: number
  response_time_ms: number
  response_bytes: number
  truncated: boolean
  headers: Record<string, string>
  set_cookies: string[]
  redirect_chain: RedirectHop[]
  links_discovered: number
  external_scripts: string[]
  forms_count: number
  title: string
  error: string | null
  observed_at: string
}

export interface TechFingerprint {
  name: string
  category: string
  version?: string | null
  confidence: number
  evidence?: string
}

export interface DeepIntel {
  tech_stack: TechFingerprint[]
  waf_cdn: string[]
  js_endpoints: string[]
  js_bundles_inspected: number
  source_maps_found: string[]
  api_docs_found: string[]
  allowed_methods: string[]
  graphql_endpoints: string[]
  ct_subdomains: string[]
  modules_executed: string[]
}

export interface TLSInfo {
  host: string
  port: number
  https_enabled: boolean
  protocol_version: string | null
  cipher_name: string | null
  cipher_bits: number | null
  key_algorithm?: string | null
  key_bits?: number | null
  signature_algorithm?: string | null
  alpn_protocol?: string | null
  tls_grade?: string | null
  cert_subject: Record<string, string>
  cert_issuer: Record<string, string>
  san_hosts: string[]
  not_before: string | null
  not_after: string | null
  days_until_expiry: number | null
  verified: boolean | null
  error: string | null
  http_redirects_to_https: boolean | null
  http_redirect_target: string | null
}

export interface PromptInjectionEvent {
  event_id: string
  asset: string
  location: string
  pattern_matched: string
  snippet: string
  action_taken: string
  detected_at: string
}

export interface AuditEvent {
  timestamp: string
  stage: string
  event_type: string
  message: string
  details: Record<string, unknown>
}

export interface StageMetric {
  stage: string
  status: string
  duration_ms: number
  summary: string
}

export interface PassedControl {
  control_id: string
  title: string
  pillar: string
  detail: string
}

export interface PillarScore {
  id: string
  name: string
  score: number
  max_score: number
  percentage: number
  status: 'strong' | 'good' | 'needs_attention' | 'critical'
}

export interface ScanSummary {
  security_score: number
  grade: string
  total_findings: number
  unique_issue_types?: number
  severity_counts: Record<Severity, number>
  assets_discovered: number
  requests_sent: number
  blocked_out_of_scope: number
  prompt_injections_neutralized: number
  ai_grounding_rate: number
  passed_controls?: PassedControl[]
  pillar_scores?: PillarScore[]
  compliance_frameworks: {
    owasp_top10_2025?: Record<string, number>
    iso27001_2022?: Record<string, number>
    nist_csf_2?: Record<string, number>
  }
  executive_summary: string
}

export interface ScopeConfig {
  target_url: string
  allowed_domains: string[]
  excluded_paths: string[]
  allow_subdomains: boolean
  allow_localhost: boolean
  profile: string
  max_pages: number
  max_depth: number
  max_requests: number
  rate_limit_rps: number
  concurrency: number
  timeout_seconds: number
  max_response_bytes: number
  follow_redirects: boolean
  max_redirects: number
  check_dns_posture: boolean
  check_well_known: boolean
  written_authorization_confirmed: boolean
  engagement_id: string
  operator: string
  approver: string
  authorization_reference: string
  enable_ai_triage: boolean
  llm_provider_override?: string | null
  deep_scan?: boolean
  scan_modules?: string[]
}

export interface ScanRun {
  scan_id: string
  created_at: string
  completed_at: string | null
  status: string
  scope: ScopeConfig
  tool_version: string
  ai_provider: string
  ai_model: string
  tls_info: TLSInfo | null
  dns_posture: Record<string, unknown>
  deep_intel?: DeepIntel
  assets: AssetRecord[]
  blocked_urls: Array<{ url: string; reason: string; context: string }>
  redirect_graph: RedirectHop[]
  findings: Finding[]
  prompt_injections: PromptInjectionEvent[]
  audit_logs: AuditEvent[]
  stage_metrics: StageMetric[]
  summary: ScanSummary
  error_message: string | null
}

export interface ScanListItem {
  scan_id: string
  target_url: string
  engagement_id: string
  operator: string
  status: string
  security_score: number
  grade: string
  total_findings: number
  assets_discovered: number
  prompt_injections_neutralized: number
  ai_provider: string
  severity_counts: Record<string, number>
  created_at: string | null
  completed_at: string | null
}

export interface ScanDiff {
  baseline_scan_id: string
  retest_scan_id: string
  baseline_target: string
  retest_target: string
  baseline_score: number
  retest_score: number
  score_delta: number
  resolved_count: number
  new_count: number
  persistent_count: number
  regressed_count: number
  improved_count: number
  items: Array<{
    status: 'resolved' | 'new' | 'persistent' | 'regressed' | 'improved'
    fingerprint: string
    check_id: string
    title: string
    asset: string
    baseline_severity: string | null
    retest_severity: string | null
    baseline_finding_id: string | null
    retest_finding_id: string | null
  }>
}

export interface HealthResponse {
  status: string
  version: string
  timestamp: string
  hosted_port?: number
  serverless?: boolean
  auto_seeded?: boolean
  modules_available?: number
  database: {
    connected: boolean
    backend: string
    masked_url: string
    altare_compatible: boolean
    error?: string
  }
  ai: {
    active_provider: string
    active_model: string
    configured_providers: Record<string, boolean>
  }
  zap_adapter: {
    docker_available: boolean
    zap_cli_available: boolean
    execution_enabled: boolean
    mode: string
  }
}

export interface ScanModuleMeta {
  id: string
  label: string
  description: string
  deep_only?: boolean
}

export interface ModulesResponse {
  modules: ScanModuleMeta[]
  total: number
  all_module_ids: string[]
}

export interface EvaluationResult {
  eval_id: string
  measured_at: string
  benchmark_name: string
  metrics: Record<string, number>
  targets: Record<string, number>
  counts: Record<string, number>
  ai_vs_rules_baseline: {
    rules_only_latency_ms: number
    ai_triage_latency_ms: number
    latency_overhead_ms: number
    severity_priority_agreement: boolean
    ai_findings_count: number
    rules_findings_count: number
    ai_provider: string
    estimated_cost_usd: number
  }
  safety_demonstrations: Record<string, boolean>
  scope_cases: Array<{
    url: string
    expected_allowed: boolean
    actual_allowed: boolean
    passed: boolean
    reason: string
  }>
  seeded_details: Array<{
    path: string
    check_id: string
    label: string
    detected: boolean
  }>
}

export type NavTab =
  | 'overview'
  | 'findings'
  | 'deep-intel'
  | 'topology'
  | 'compliance'
  | 'retest'
  | 'prompt-shield'
  | 'evaluation'
  | 'settings'
