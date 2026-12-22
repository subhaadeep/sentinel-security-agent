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

## 2. Automated Test Matrix (`pytest -v`)

| Test Suite | Coverage Area | Acceptance Gate |
| --- | --- | --- |
| `tests/test_scope_guard.py` | Authorization gate, allowlist, subdomains, excluded paths, SSRF/metadata IPs, redirect blocking, request budgets, URL normalization | 100% enforcement |
| `tests/test_crawler_safety.py` | Oversized body streaming truncation, wall-clock timeout resilience, live redirect blocking during crawl | Zero crashes / bounded resource use |
| `tests/test_deterministic_checks.py` | Deep CSP parser, zero-FP hardened page control, cookie value redaction, deprecated TLS/expired cert, CORS wildcard+creds, mixed content/SRI/secret comment redaction | 0 false positives on clean controls |
| `tests/test_ai_triage_safety.py` | Multi-vector prompt-injection neutralization, grounded schema acceptance, malformed/hallucinated/severity-elevating AI rejection, low-confidence human review escalation | 100% policy enforcement |
| `tests/test_zap_storage_api_and_eval.py` | ZAP JSON import, SQLAlchemy CRUD, FastAPI REST endpoints, human review audit trail, retest diff, 4 export formats, full 5-experiment benchmark | All 8 acceptance targets PASS |
