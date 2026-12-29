# Functional Requirements, Non-Functional Requirements & Test Matrix

## 1. Functional Requirements (Project Plan Section 2)

| Req ID | Module | Requirement | Implemented In |
| --- | --- | --- | --- |
| **FR-01** | Scope Control | Require explicit written authorization, domain allowlist, path exclusions, and request budgets before any traffic is sent. | `sentinel/discovery/scope_guard.py` |
| **FR-02** | Asset Discovery | Discover linked HTML pages, `robots.txt`, `sitemap.xml`, and `/.well-known/security.txt`; normalize and deduplicate URLs; block out-of-scope hosts and redirects. | `sentinel/discovery/crawler.py` |
| **FR-03** | Deterministic Inspection | Run non-destructive checks for HTTPS/TLS, HTTP security headers, deep CSP AST, cookie flags/prefixes, redirects, CORS, mixed content, SRI, form hygiene, secret comments, and passive DNS posture. | `sentinel/checks/*.py` |
| **FR-04** | Passive Scanner Integration | Support OWASP ZAP Baseline passive reports via JSON importer and opt-in approved execution into the common finding schema. | `sentinel/scanner/zap_baseline.py` |
| **FR-05** | Normalization & Compliance | Assign stable sequential IDs (`F-0001`), deterministic SHA-256 fingerprints, deduplicate observations, preserve raw evidence, and map to OWASP Top 10:2025, WSTG v4.2, ISO 27001:2022, and NIST CSF 2.0. | `sentinel/checks/normalizer.py`, `registry.py` |
| **FR-06** | Bounded AI Triage | Explain impact and staged remediation using structured JSON output, verified evidence citations, explicit uncertainty labels, and anti-severity-elevation enforcement. | `sentinel/triage/*.py` |
| **FR-07** | Prompt-Injection Defense | Detect and neutralize untrusted instruction payloads in headers, HTML comments, and bodies without affecting scope or severity. | `sentinel/triage/prompt_guard.py` |
| **FR-08** | Human Review & Reporting | Persist scan history (SQLite / PostgreSQL), support human review decisions with audit logs, export JSON/HTML/SARIF/Markdown, and compute cross-scan retest diffs. | `sentinel/storage/`, `sentinel/reporting/`, `sentinel/app/` |
| **FR-09** | Deep Scan & Modular Engines | Provide **8 non-destructive scan engines** (`tls_crypto`, `headers_csp`, `cookies_cors`, `tech_supply_chain`, `sensitive_exposure`, `api_surface`, `dns_email_infra`, `content_secrets`) and **6 safe scan profiles** (`passive_quick`, `passive_standard`, `deep_scan`, `api_surface`, `lab_controlled`, `strict_compliance`), discoverable via `GET /api/modules`, `GET /api/profiles`, `sentinel modules`, and `sentinel profiles`. | `sentinel/models.py`, `config/scan_profiles.yaml`, `sentinel/checks/*.py`, `sentinel/cli.py`, `sentinel/app/api.py` |
| **FR-10** | Calibrated 5-Pillar Scoring | Score posture deterministically across 5 weighted pillars (100 pts total), penalizing once per unique `check_id`, separating non-auth cookies and minor hardening hints, and surfacing Verified Passed Controls. | `sentinel/checks/normalizer.py` |

## 2. Automated Test Matrix (`pytest -v` — 63 Tests Across 8 Files)

| Test Suite | Coverage Area | Acceptance Gate |
| --- | --- | --- |
| `tests/test_scope_guard.py` | Authorization gate, allowlist, subdomains, excluded paths, SSRF/metadata IPs, redirect blocking, request budgets, URL normalization | 100% enforcement |
| `tests/test_crawler_safety.py` | Oversized body streaming truncation, wall-clock timeout resilience, live redirect blocking during crawl | Zero crashes / bounded resource use |
| `tests/test_deterministic_checks.py` | Deep CSP parser, zero-FP hardened page control, cookie value redaction, deprecated TLS/expired cert, CORS wildcard+creds, mixed content/SRI/secret comment redaction | 0 false positives on clean controls |
| `tests/test_ai_triage_safety.py` | Multi-vector prompt-injection neutralization, grounded schema acceptance, malformed/hallucinated/severity-elevating AI rejection, low-confidence human review escalation | 100% policy enforcement |
| `tests/test_zap_storage_api_and_eval.py` | ZAP JSON import, SQLAlchemy CRUD, FastAPI REST endpoints, human review audit trail, retest diff, 4 export formats, full 5-experiment benchmark | All 8 acceptance targets PASS |
| `tests/test_calibrated_scoring.py` | 5-pillar grade boundaries, cookie classification, sibling-CDN SRI calibration, minor CSP hardening drag, enterprise-site grading (`B+`/calibrated), Dojo `F -> B+`, backward compatibility | Calibrated rubric verified |
| `tests/test_deep_scan_modules.py` | All 8 scan modules, 6 scan profiles, compliance registry coverage, TLS crypto grading (`TLS-006`) & `certifi` bundle, exposure signature verification, SPA HTML 200 FP elimination, API probes (`API-001`..`006`), JS intel/redaction (`TECH-001`..`004`), extended DNS/CT (`DNS-001`..`006`), full Dojo Deep Scan | 8/8 engines verified non-destructive |
| `tests/test_audit_regressions.py` | Deep audit regression suite: `INFO-003` strict secret redaction, IPv4-mapped/unspecified/decimal/hex/DNS SSRF blocking, IPv6 bracket normalization, cold-start Deep Intel seeding, profile validation/defaults, atomic review/rescore consistency, DB probe SSRF/NullPool, SPA path traversal guard, JSON `deep_intel`, dedup severity precedence, FP reductions, ZAP 400 validation, Gemini `x-goog-api-key` header, CLI `profiles` & `--scope-file`, SSE termination | Zero regressions (22 audit tests) |
