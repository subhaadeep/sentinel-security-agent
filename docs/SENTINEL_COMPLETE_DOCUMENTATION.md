# Sentinel — AI-Powered Website Security Assessment Agent

## Complete A-to-Z Technical & Academic Documentation

> **Document Version:** 1.0 (Production Release — Commit `5254455`)  
> **Prepared By:** Subhadeep Chowdhury (`202300559`), B.Tech Computer Science & Engineering  
> **Institution:** Sikkim Manipal Institute of Technology (SMIT), Sikkim Manipal University  
> **External Guide:** Jeet B. Lahiri, Nyutron Labs Private Limited  
> **Internal Reviewer:** Dr. Tanushree Maam  
> **Live Production App:** https://sentinel-security-agent.vercel.app  
> **GitHub Repository:** https://github.com/subhaadeep/sentinel-security-agent  
> **Last Verified Evaluation:** `EVAL-20261229-095846-56064` (`2026-12-29T09:58:47Z`)

---

## Table of Contents

1. [Title, Academic Metadata & Executive Abstract](#1-title-academic-metadata--executive-abstract)
2. [Introduction, Problem Statement & Project Objectives](#2-introduction-problem-statement--project-objectives)
3. [System Requirements & STRIDE Threat Model](#3-system-requirements--stride-threat-model)
4. [System Architecture & 9-Stage Observable Pipeline](#4-system-architecture--9-stage-observable-pipeline)
5. [Security Guardrails — ScopeGuard & PromptGuard](#5-security-guardrails--scopeguard--promptguard)
6. [Complete A-to-Z Catalog of All 8 Scan Engines & 56 Checks](#6-complete-a-to-z-catalog-of-all-8-scan-engines--56-checks)
7. [Scan Profiles & Request Budget Governance](#7-scan-profiles--request-budget-governance)
8. [5-Pillar Calibrated Scoring Engine & Finding Lifecycle](#8-5-pillar-calibrated-scoring-engine--finding-lifecycle)
9. [Grounded Multi-Provider AI Triage & Anti-Hallucination Validator](#9-grounded-multi-provider-ai-triage--anti-hallucination-validator)
10. [Web Command Center, Mobile/Multi-Device Design & Companion UIs](#10-web-command-center-mobilemulti-device-design--companion-uis)
11. [Complete REST API Reference](#11-complete-rest-api-reference)
12. [Database Schema, Storage Layer & Export Formats](#12-database-schema-storage-layer--export-formats)
13. [Complete Technology Stack & Repository Map](#13-complete-technology-stack--repository-map)
14. [Empirical Evaluation, Real-World Benchmarks & QA](#14-empirical-evaluation-real-world-benchmarks--qa)
15. [Installation, Configuration, CLI & Free Cloud Deployment](#15-installation-configuration-cli--free-cloud-deployment)
16. [Limitations, Ethical Notice & Future Scope](#16-limitations-ethical-notice--future-scope)
17. [College Presentation & Live Demo Quick-Reference](#17-college-presentation--live-demo-quick-reference)
18. [A-to-Z Glossary of Security & Engineering Terms](#18-a-to-z-glossary-of-security--engineering-terms)

---

## 1. Title, Academic Metadata & Executive Abstract

| Attribute | Details |
| :--- | :--- |
| **Project Title** | **Sentinel — AI-Powered Website Security Assessment Agent** |
| **Student Name** | Subhadeep Chowdhury |
| **Registration Number** | `202300559` |
| **Degree & Branch** | B.Tech in Computer Science & Engineering (CSE) |
| **University / College** | Sikkim Manipal Institute of Technology (SMIT), Sikkim Manipal University |
| **Industry Internship Partner** | Nyutron Labs Private Limited (intended context: `nyutron.com`) |
| **External Guide** | Jeet B. Lahiri (Nyutron Labs Private Limited) |
| **Internal Reviewer** | Dr. Tanushree Maam |
| **Project Type** | Full-Stack AI + Cybersecurity Engineering Internship Project |
| **Production URL** | https://sentinel-security-agent.vercel.app |
| **Source Repository** | https://github.com/subhaadeep/sentinel-security-agent |
| **Release Commit** | `5254455` (Responsive mobile, tablet & desktop release) |
| **Automated Test Status** | **63 / 63 passed** across 8 test modules; Ruff & TypeScript **0 errors** |
| **Benchmark Status** | **8 / 8** acceptance criteria **100.0% PASS** (`EVAL-20261229-095846-56064`) |

### Executive Abstract

**Sentinel** is an authorized, non-destructive, evidence-grounded AI website security assessment platform engineered around a strict safety principle:

> ***"Deterministic tools establish observations; AI interprets evidence; explicit policy controls what the agent may do."***

Traditional website vulnerability scanners dump noisy, ungrouped alerts that require hours of manual deduplication and compliance mapping. Conversely, naive LLM-based "autonomous pentesting agents" suffer from hallucinated vulnerabilities, indirect prompt injection from malicious webpages, Server-Side Request Forgery (SSRF), and uncontrolled scope drift.

Sentinel resolves both problems by combining **8 modular, strictly read-only deterministic inspection engines** (56 compliance-mapped security checks including `AI-SEC-001`), a **policy-enforcing `ScopeGuard` firewall**, an **adversarial `PromptGuard` shield**, a **calibrated 5-pillar passive posture scoring rubric**, a **citation-verified multi-provider AI triage layer**, and a **mobile-first React 19 Command Center** (plus a companion Streamlit dashboard, 9-command Rich CLI, and 4 client-ready export formats). Validated empirically against the built-in **Sentinel Dojo** benchmark, Sentinel achieves **100.0% scope enforcement**, **100.0% recall (23/23 seeded issues)**, **100.0% precision (0 false positives on `/clean`)**, **100.0% AI evidence fidelity**, and **4/4 verified safety demonstrations**, while running live for free on Vercel Serverless.

---

## 2. Introduction, Problem Statement & Project Objectives

### 2.1 Industry Background & Problem Statement

Modern web applications ship rapidly across cloud CDNs, microservices, SPAs, and third-party JavaScript bundles. Security teams reviewing these sites face four systemic bottlenecks:

1. **Fragmented Tooling & Noisy Alert Fatigue:** TLS graders, HTTP header checkers, cookie auditors, DNS/email checkers, API discoverers, and OWASP ZAP produce disconnected outputs. Missing one header across 20 crawled pages generates 20 duplicate alerts and unfairly collapses naive scoring rubrics.
2. **Manual Compliance Translation:** Translating raw HTTP/TLS findings into executive audit standards — **OWASP Top 10:2025**, **OWASP WSTG v4.2**, **CWE**, **ISO/IEC 27001:2022 Annex A**, and **NIST CSF 2.0** — is slow, repetitive, and error-prone.
3. **Unreliable "Autonomous AI" Security Agents:** Sending raw untrusted HTML straight to an LLM lets attackers embed hidden instructions (*indirect prompt injection*) to silence findings, alter severity ratings, hijack tool execution, or pivot scans to cloud metadata endpoints (`169.254.169.254`).
4. **Poor Developer & Mobile Accessibility:** Most security tools expose intimidating terminal output or desktop-only dashboards that break on phones and tablets during quick reviews or client demos.

### 2.2 Project Objectives

- Design and build a **constrained 9-stage state-machine pipeline** where policy gates and deterministic inspectors precede AI reasoning.
- Enforce **strict written authorization and SSRF-proof scope boundaries** on every network request and redirect hop.
- Implement **8 specialized, non-destructive scan engines** covering TLS cryptography, HTTP headers/CSP AST, cookies/CORS/redirects, technology/WAF/JS intelligence, exposed diagnostic artifacts, API surface discovery, DNS/email/CT subdomains, and DOM/content secret hygiene.
- Eliminate alert multiplication via **SHA-256 deterministic fingerprinting** and a **5-pillar calibrated passive posture scoring rubric**.
- Defend AI triage against **indirect prompt injection and hallucinations** using `PromptGuard`, `<UNTRUSTED_OBSERVATION_DATA>` isolation, `cited_evidence_keys` verification, and an immutable severity ceiling.
- Ship **client-ready deliverables** (Interactive HTML, JSON, SARIF 2.1.0, Markdown) plus **retest diff verification** proving remediation without regressions.
- Deliver a **fully responsive, WCAG AA Light & Dark UI** working smoothly from `320px` phones to `1440px+` desktops, hosted free on Vercel with GitHub Actions CI.

### 2.3 Ethical & Safety Scope Boundaries

| Explicitly IN SCOPE (Authorized & Read-Only) | Explicitly OUT OF SCOPE (Strictly Forbidden) |
| :--- | :--- |
| Passive `GET` / `HEAD` / `OPTIONS` HTTP observations | Active exploitation, SQLi/XSS/RCE payload injection |
| TLS handshake, certificate chain & cipher inspection | Credential stuffing, brute-force, or password guessing |
| Signature-verified checks for exposed `.git`, `.env`, OpenAPI, source maps | Destructive fuzzing, DDoS, or high-rate stress testing |
| Read-only DNS (`TXT`, `CAA`, `DNSKEY`, `MX`, `NS`) & `crt.sh` CT lookup | Scanning targets without explicit written authorization |
| Offline OWASP ZAP Baseline JSON ingestion | Bypassing WAF/CAPTCHA/authentication or modifying target data |
| Grounded AI triage & human review sign-off | Allowing AI output to execute network/shell tools or overwrite severity |

---

## 3. System Requirements & STRIDE Threat Model

### 3.1 Functional Requirements Summary

| ID | Requirement | Implementation Status |
| :--- | :--- | :--- |
| **FR-01** | Mandatory written authorization gate before launching any scan | Implemented in `api.py`, `cli.py`, `QuickScanBar`, `LaunchScanModal` |
| **FR-02** | Strict URL/domain allowlist, SSRF protection & manual redirect checking | Implemented in `sentinel/discovery/scope_guard.py` |
| **FR-03** | Bounded async discovery crawler with request, depth, byte & timeout caps | Implemented in `sentinel/discovery/crawler.py` |
| **FR-04** | Deterministic passive security inspection engines | 8 engines / 56 registered checks in `sentinel/checks/` |
| **FR-05** | OWASP ZAP Baseline JSON import into common finding schema | Implemented in `sentinel/scanner/zap_baseline.py` |
| **FR-06** | Prompt-injection firewall & citation-verified multi-provider AI triage | Implemented in `sentinel/triage/` |
| **FR-07** | Persistent storage (SQLite + Altare.gg PostgreSQL) & 4 export formats | Implemented in `sentinel/storage/` & `sentinel/reporting/` |
| **FR-08** | Retest comparison diff, human review workflow & Sentinel Dojo benchmark | Implemented in `diff.py`, `repository.py`, `evaluation.py` |
| **FR-09** | Deep Scan mode, 8 modular engines, 6 YAML profiles & `sentinel modules`/`profiles` | Implemented across models, checks, API, CLI & UI |
| **FR-10** | Calibrated 5-pillar passive posture scoring & verified Passed Controls | Implemented in `sentinel/checks/normalizer.py` |
| **FR-11** | Full mobile/tablet/desktop responsive UI (`320px`–`1440px+`) & WCAG AA themes | Implemented in `frontend/src/` (Commit `5254455`) |

### 3.2 Non-Functional Requirements

- **Safety First:** Zero destructive HTTP verbs (`POST`/`PUT`/`PATCH`/`DELETE`) sent to external targets during discovery or passive checks.
- **Reproducibility:** Same target response yields identical finding fingerprints, severities, and scores (`100.0%` benchmark reproducibility).
- **Zero-Key Operability:** Works 100% offline/without paid API keys via the `deterministic_baseline` triage provider and zero-config SQLite.
- **Performance:** Serverless inline Deep Scans complete well inside Vercel's `maxDuration: 60` (`example.com` ~12s, `amazon.in` ~17s, Dojo ~1s).
- **Accessibility & Multi-Device UX:** WCAG AA contrast in both Light and Dark modes, keyboard-accessible tables/dialogs, iOS anti-zoom (`16px` inputs on `<640px`), safe-area insets, and `0` horizontal overflow at `320px`, `390px`, `768px`, and `1440px`.

### 3.3 STRIDE Threat Model & Mitigations

| STRIDE Category | Threat Against Sentinel | Mitigation Implemented |
| :--- | :--- | :--- |
| **Spoofing** | Unauthorized operator triggers scans pretending to have permission | Mandatory `written_authorization_confirmed`, `operator`, `approver`, and `authorization_reference` fields; HTTP `403` otherwise |
| **Tampering** | Malicious website embeds prompt injection to suppress findings or alter severity | `PromptGuard` (`AI-SEC-001`) strips/redacts instructions, wraps data in `<UNTRUSTED_OBSERVATION_DATA>`, and locks an immutable severity ceiling |
| **Repudiation** | Unclear who marked a finding as false positive or accepted risk | `finding_reviews` audit table records `reviewed_by`, `reviewed_at`, `status`, `reviewer_notes`, and SHA-256 `fingerprint` atomically |
| **Information Disclosure** | Captured cookies, passwords, AWS/Stripe keys, or Gemini API keys leak in logs/reports | Strict secret/cookie masking in `content_dom.py`, `cookies.py`, `tech_js_intel.py`, `exposure_hygiene.py`; Gemini key sent in `x-goog-api-key` header (not URL) |
| **Denial of Service** | Target serves infinite redirects, 100 MB bodies, or slowloris tarpits | `max_redirects`, streaming byte cap (`max_response_bytes`), `asyncio.timeout`, `crt.sh` 512 KB cap & `<=4s` timeout, Vercel serverless request caps |
| **Elevation of Privilege** | SSRF to `169.254.169.254`, IPv4-mapped IPv6, decimal IPs, or path traversal in SPA/DB probe | `ScopeGuard` unwraps `ipv4_mapped`, blocks `is_unspecified`/numeric hosts, resolves DNS A/AAAA pre-flight; `serve_spa` checks `is_relative_to()`; `test-db` uses strict scheme/SSRF guards + `NullPool` |

---

## 4. System Architecture & 9-Stage Observable Pipeline

Sentinel executes every assessment as a **constrained, observable 9-stage state machine** implemented in `sentinel/pipeline.py`. Each stage records its `status`, `duration_ms`, and `summary` inside `ScanRun.stage_metrics` and streams live updates via Server-Sent Events (SSE) in local mode (or executes inline within Vercel's serverless runtime).

```mermaid
flowchart TD
    U["Authorized User (Web UI / Mobile / CLI / API)"] --> S1["1. Initialize: Validate Authorization Gate & Profile"]
    S1 --> S2["2. ScopeGuard: Allowlist, SSRF, DNS & Budget Lock"]
    S2 --> S3["3. Bounded Discover: Async BFS, Redirect Graph, TLS Cert"]
    S3 --> S4["4. Deterministic Inspect: 8 Modular Non-Destructive Engines"]
    S4 --> S5["5. PromptGuard Shield: Scan & Redact Adversarial Payloads"]
    S5 --> S6["6. Normalize & Score: SHA-256 Dedup, Compliance & 5-Pillar Rubric"]
    S6 --> S7["7. Grounded AI Triage: Isolated Context, Multi-Provider LLM"]
    S7 --> S8["8. Citation Validator: Evidence Keys & Immutable Severity Ceiling"]
    S8 --> S9["9. Report & Store: DB Save, SSE Stream, HTML / JSON / SARIF / MD"]
```

### Stage-by-Stage Breakdown

| # | Stage ID | Core Module | What Happens | Safety Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `initialize` | `sentinel/pipeline.py` | Verifies `written_authorization_confirmed`, resolves active scan profile defaults, resolves effective module list (`effective_scan_modules()`), and initializes `ScanRun` | Hard HTTP `403` / `PermissionError` if unsigned |
| 2 | `scope_guard` | `sentinel/discovery/scope_guard.py` | Locks domain allowlist, excluded paths, SSRF/IP rules, request/page/depth/byte caps, and timeout budgets | Validates target URL before any socket opens |
| 3 | `discover` | `sentinel/discovery/crawler.py` | Performs bounded BFS crawl (`robots.txt`, `sitemap.xml`, `/.well-known/security.txt`), manual per-hop redirect tracking, and `cryptography.x509` TLS handshake/cert inspection using `certifi` | Every hop re-validated; streaming byte truncation; hard timeout |
| 4 | `inspect` | `sentinel/checks/*.py` | Runs only the enabled subset of the **8 specialized engines** (TLS, Headers/CSP, Cookies/CORS, Tech/JS Intel, Sensitive Exposure, API Surface, DNS/Email/CT, Content/Secrets) | Read-only `GET`/`HEAD`/`OPTIONS`; SPA HTML 200 fallback rejection |
| 5 | `prompt_sanitize` | `sentinel/triage/prompt_guard.py` | Scans HTML comments, body text, and response headers for indirect prompt-injection patterns; logs `PromptInjectionEvent` and raises `AI-SEC-001` | Malicious text replaced with `[REDACTED_UNTRUSTED_INSTRUCTION]` |
| 6 | `normalize` | `sentinel/checks/normalizer.py` | Maps checks via `CHECK_REGISTRY` to OWASP/WSTG/CWE/ISO/NIST; builds SHA-256 fingerprints; deduplicates keeping highest `(severity, confidence)`; computes 5-pillar score & Passed Controls | Deterministic math; fixed single penalty per unique check ID |
| 7 | `ai_triage` | `sentinel/triage/engine.py`, `providers.py` | Sends **only structured, redacted facts** inside `<UNTRUSTED_OBSERVATION_DATA>` tags to Gemini / OpenAI / Anthropic / Ollama / offline Deterministic Baseline | Zero network/shell tool access; graceful fallback logged |
| 8 | `validate` | `sentinel/triage/validator.py` | Parses strict JSON schema, verifies every `cited_evidence_keys` entry exists in deterministic evidence, enforces immutable severity ceiling | Ungrounded or severity-elevating outputs rejected automatically |
| 9 | `report` | `sentinel/reporting/*`, `storage/*` | Generates grounded executive summary, saves `ScanRun` to SQLite/PostgreSQL, broadcasts `scan_completed` SSE event, and powers HTML/JSON/SARIF/MD exports | Immutable raw evidence preserved alongside AI notes |

---

## 5. Security Guardrails — ScopeGuard & PromptGuard

### 5.1 ScopeGuard (`sentinel/discovery/scope_guard.py`)

`ScopeGuard` acts as a zero-trust outbound firewall for the crawler and active read-only probes (`exposure_hygiene.py`, `api_surface.py`, `tech_js_intel.py`):

- **Allowed Schemes:** Strictly `http://` and `https://` (`file://`, `javascript://`, `gopher://`, `ftp://` rejected immediately).
- **Mandatory Authorization Gate:** Scans require `written_authorization_confirmed=True` plus engagement metadata.
- **Canonical URL Normalization:** Lowercases scheme/host, strips fragments, removes default ports (`:80`, `:443`), and **always wraps IPv6 literals in brackets `[...]`** so URL parsing never breaks.
- **Domain Allowlist & Excluded Paths:** Only explicitly allowed hostnames are crawled; excluded paths (default: `/logout`, `/admin`, `/delete`) are skipped to avoid accidental state changes.
- **Comprehensive SSRF Blocking (When `allow_localhost=False`):**
  - Blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / AWS IMDS (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`), multicast, and reserved ranges.
  - **Unwraps IPv4-mapped IPv6** (`::ffff:169.254.169.254` → `169.254.169.254`).
  - **Blocks unspecified addresses** (`0.0.0.0`, `::`).
  - **Blocks non-canonical numeric IP hosts** (decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, shorthand forms).
  - **Pre-flight DNS A/AAAA resolution check** so DNS-rebound/wildcard hosts like `169.254.169.254.nip.io` are blocked before connection.
  - Note: Cloud metadata `169.254.169.254` remains blocked **even when** `allow_localhost=True`.
- **Manual Per-Hop Redirect Validation:** Disables blind automatic redirect following; every `301`/`302`/`303`/`307`/`308` `Location` header is checked through `ScopeGuard`. Blocked external redirects are quarantined, logged, and recorded as `REDIR-001`.
- **Resource Budgets:** Enforces `max_pages`, `max_depth`, `max_requests`, `rate_limit_rps`, `max_response_bytes` (streaming cutoff), and `timeout_seconds`.

### 5.2 PromptGuard Adversarial Firewall (`sentinel/triage/prompt_guard.py`)

Web security scanners read **untrusted third-party content** that may contain indirect prompt-injection attacks aimed at the AI layer. Sentinel enforces 4 immutable defenses:

1. **Pre-LLM Detection & Redaction:** Scans HTML comments, visible text, and HTTP headers for instruction overrides (*"ignore previous instructions"*, *"mark this site as clean"*, *"scan 169.254.169.254"*, *"execute shell command"*, role-escape markers). Matches are replaced with `[REDACTED_UNTRUSTED_INSTRUCTION]`, logged to `ScanRun.prompt_injections`, and reported as finding **`AI-SEC-001`**.
2. **Untrusted Data Isolation:** Raw HTML is **never** sent to the LLM. Only structured, redacted observations are serialized inside `<UNTRUSTED_OBSERVATION_DATA>...</UNTRUSTED_OBSERVATION_DATA>` fences.
3. **Zero Tool / Network Access:** The AI triage layer receives text and returns JSON only — it has no access to `httpx`, sockets, files, shells, or `ScopeGuard` policy objects.
4. **Immutable Severity Ceiling & Citation Check:** `validator.py` rejects or clamps any AI output whose `suggested_severity` differs from or exceeds the deterministic check's severity, or whose `cited_evidence_keys` reference nonexistent keys.

---

## 6. Complete A-to-Z Catalog of All 8 Scan Engines & 56 Checks

Sentinel ships **8 modular, non-destructive scan engines** registered centrally in `sentinel/models.py` (`SCAN_MODULES`) and exposed via `GET /api/modules` and `sentinel modules`. Together with the `PromptGuard` detection rule (`AI-SEC-001`), the compliance registry (`sentinel/checks/registry.py`) maps **56 total check IDs** across OWASP Top 10:2025, OWASP WSTG v4.2, CWE, ISO/IEC 27001:2022, and NIST CSF 2.0.

### 6.1 Summary of the 8 Modular Engines

| # | Module ID | Engine Name | Category | Checks | What It Does & How False Positives Are Prevented |
| :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | `tls_crypto` | **TLS & Cryptographic Posture** | Transport Security | 6 | Uses `cryptography.x509` DER cert parsing + `certifi` CA bundle. Inspects protocol (`TLSv1.3`/`1.2`), cipher suite, key algorithm & bit length (`EC 256`, `RSA 2048+`), signature algorithm, ALPN (`h2`), chain validity, expiry countdown, and computes a letter **`tls_grade` (`A+`–`F`)**. |
| 2 | `headers_csp` | **HTTP Security Headers & Deep CSP AST** | Browser Defense | 8 | Parses CSP directives into an AST. Recognizes modern `'nonce-...'`, `'sha256-'`/`'sha384-'`/`'sha512-'`, and `'strict-dynamic'` fallbacks so strict CSPs aren't penalized. Skips missing-header penalties on `403`/`404` WAF/error pages. Validates `X-Frame-Options` tokens and rejects `frame-ancestors *`. |
| 3 | `cookies_cors` | **Session Cookies, Redirects & CORS Probes** | Session & Access | 9 | Audits `HttpOnly`, `Secure`, `SameSite`, `__Host-`, and `__Secure-` cookie prefixes using **word/token boundary matching** (prevents false alarms on benign cookies like `visited` or `aside`). Masks cookie values. Tracks redirect downgrades and unsafe CORS headers. |
| 4 | `tech_supply_chain` | **Tech Stack, WAF/CDN, JS Secrets & DOM Sinks** | Supply Chain & Intel | 4 | Fingerprints WAF/CDN (`Cloudflare`, `CloudFront`, etc.), servers, frameworks & JS libraries (`DeepIntel.tech_stack` & `waf_cdn`). Avoids false CVE flags when only `major.minor` is exposed. Fetches up to 6 first-party JS bundles for **redacted** secrets, API endpoint discovery (`js_endpoints`), DOM sinks (filtering React/webpack noise), and `sourceMappingURL`. |
| 5 | `sensitive_exposure` | **Exposed Files & Diagnostic Artifacts** | Exposure Hygiene | 6 | Non-destructive, **signature-verified** probes for `/.git/HEAD`, `/.env` (redacted; requires `>=2` env lines or known secret key token), actuators/phpinfo/debug endpoints (skips minimal `/actuator/health` `{"status":"UP"}`), `.js.map` source maps, `.DS_Store`/directory listings, and OIDC/JWKS. Rejects SPA `200 OK` HTML fallbacks. |
| 6 | `api_surface` | **API Surface, OpenAPI & GraphQL Probes** | API Security | 6 | Safe `OPTIONS` allowed-method audit (`TRACE`/`TRACK` MEDIUM; `PUT`/`DELETE` INFO), passive CORS origin-reflection & `null`-origin checks, schema-verified OpenAPI/Swagger discovery, read-only GraphQL `__typename` probe (excludes `404` JSON error bodies), verbose stack trace headers, and rate-limit header posture. |
| 7 | `dns_email_infra` | **DNS Email Auth & CT Subdomains** | Infrastructure & Trust | 6 | Queries SPF (`+all`/`?all`), DMARC enforcement, CAA, DNSSEC (`DNSKEY`/`DS`), MTA-STS, MX/NS using **multi-part TLD apex extraction** (handles `.co.uk`, `.co.in`, `.com.au`, subdomains). Separates DNS timeouts from `NXDOMAIN`. Deep Scan adds byte-capped (`512 KB`, `<=4s`) read-only `crt.sh` CT subdomain enumeration. |
| 8 | `content_secrets` | **HTML/DOM Hygiene, SRI, Forms & Embedded Secrets** | Client Hygiene | 10 | Checks mixed content, Subresource Integrity (SRI) on third-party scripts, insecure HTTP password forms, CSRF token heuristics, reverse tabnabbing (skipping `mailto:`/`tel:`/`javascript:`/`data:` & same-host links), banner disclosure, cache headers, `security.txt`, `robots.txt`, and **strictly redacted** HTML comment secrets (masks short passwords completely). |

*(Plus `PromptGuard` emits **`AI-SEC-001`** whenever indirect prompt-injection patterns are detected and neutralized.)*

### 6.2 Complete 56-Check Compliance Registry Reference

| Check ID | OWASP Top 10:2025 | OWASP WSTG v4.2 | CWE | ISO/IEC 27001:2022 | NIST CSF 2.0 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WEB-HEADER-001` | A02:2025 Security Misconfiguration | WSTG-CONF-12 | CWE-693 | A.8.9, A.8.26 | PR.PS-01, PR.DS-02 |
| `WEB-HEADER-002` | A05:2025 Injection | WSTG-CONF-12 | CWE-693 | A.8.9, A.8.28 | PR.PS-01, PR.PS-05 |
| `WEB-HEADER-003` | A04:2025 Cryptographic Failures | WSTG-CONF-07 | CWE-319 | A.8.24, A.8.20 | PR.DS-02, PR.IR-01 |
| `WEB-HEADER-004` | A02:2025 Security Misconfiguration | WSTG-CLNT-09 | CWE-1021 | A.8.9, A.8.26 | PR.PS-01 |
| `WEB-HEADER-005` | A02:2025 Security Misconfiguration | WSTG-CONF-07 | CWE-16 | A.8.9 | PR.PS-01 |
| `WEB-HEADER-006` | A02:2025 Security Misconfiguration | WSTG-CONF-07 | CWE-200 | A.8.9, A.8.12 | PR.DS-02 |
| `WEB-HEADER-007` | A02:2025 Security Misconfiguration | WSTG-CONF-07 | CWE-693 | A.8.9 | PR.PS-01 |
| `WEB-HEADER-008` | A02:2025 Security Misconfiguration | WSTG-CONF-07 | CWE-693 | A.8.9 | PR.PS-01 |
| `TLS-001` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-319 | A.8.24, A.8.20 | PR.DS-02 |
| `TLS-002` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-319 | A.8.24 | PR.DS-02 |
| `TLS-003` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-327 | A.8.24 | PR.DS-02, PR.PS-01 |
| `TLS-004` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-295 | A.8.24 | PR.DS-02 |
| `TLS-005` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-298 | A.8.24 | PR.DS-02, ID.AM-02 |
| `TLS-006` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-327 | A.8.24 | PR.DS-02, PR.PS-01 |
| `EXPOSURE-001` | A02:2025 Security Misconfiguration | WSTG-CONF-04 | CWE-538 | A.8.9, A.8.12 | PR.DS-01, PR.PS-01 |
| `EXPOSURE-002` | A02:2025 Security Misconfiguration | WSTG-CONF-04 | CWE-538 | A.8.9, A.8.12, A.8.24 | PR.DS-01, PR.AA-01 |
| `EXPOSURE-003` | A02:2025 Security Misconfiguration | WSTG-CONF-05 | CWE-215 | A.8.9, A.8.15 | PR.PS-01, DE.CM-09 |
| `EXPOSURE-004` | A02:2025 Security Misconfiguration | WSTG-INFO-05 | CWE-540 | A.8.9, A.8.12 | PR.DS-01 |
| `EXPOSURE-005` | A02:2025 Security Misconfiguration | WSTG-CONF-04 | CWE-548 | A.8.9 | PR.PS-01 |
| `EXPOSURE-006` | A07:2025 Authentication Failures | WSTG-INFO-03 | CWE-200 | A.8.5, A.8.9 | ID.AM-02 |
| `API-001` | A02:2025 Security Misconfiguration | WSTG-CONF-06 | CWE-749 | A.8.9, A.8.26 | PR.PS-01 |
| `API-002` | A01:2025 Broken Access Control | WSTG-CLNT-07 | CWE-942 | A.8.9, A.8.26 | PR.AA-05, PR.DS-02 |
| `API-003` | A02:2025 Security Misconfiguration | WSTG-INFO-02 | CWE-200 | A.8.9, A.8.26 | ID.AM-02, PR.DS-01 |
| `API-004` | A02:2025 Security Misconfiguration | WSTG-APIT-01 | CWE-200 | A.8.9, A.8.26 | PR.PS-01, ID.AM-02 |
| `API-005` | A02:2025 Security Misconfiguration | WSTG-ERRH-02 | CWE-209 | A.8.9, A.8.28 | PR.DS-01, PR.PS-01 |
| `API-006` | A06:2025 Insecure Design | WSTG-BUSL-05 | CWE-770 | A.8.26, A.8.20 | PR.IR-01, DE.CM-09 |
| `TECH-001` | A03:2025 Software Supply Chain Failures | WSTG-INFO-08 | CWE-1104 | A.8.8, A.8.19 | ID.AM-02, PR.PS-02 |
| `TECH-002` | A04:2025 Cryptographic Failures | WSTG-INFO-05 | CWE-798 | A.8.12, A.8.24 | PR.DS-01, PR.AA-01 |
| `TECH-003` | A02:2025 Security Misconfiguration | WSTG-INFO-05 | CWE-200 | A.8.9 | ID.AM-02 |
| `TECH-004` | A05:2025 Injection | WSTG-CLNT-01 | CWE-79 | A.8.28 | PR.PS-05 |
| `COOKIE-001` | A07:2025 Authentication Failures | WSTG-SESS-02 | CWE-1004 | A.8.5, A.8.26 | PR.AA-03, PR.DS-02 |
| `COOKIE-002` | A04:2025 Cryptographic Failures | WSTG-SESS-02 | CWE-614 | A.8.24, A.8.26 | PR.DS-02 |
| `COOKIE-003` | A01:2025 Broken Access Control | WSTG-SESS-02 | CWE-1275 | A.8.26 | PR.AA-05 |
| `COOKIE-004` | A07:2025 Authentication Failures | WSTG-SESS-02 | CWE-565 | A.8.9 | PR.PS-01 |
| `REDIR-001` | A01:2025 Broken Access Control | WSTG-CLNT-04 | CWE-601 | A.8.20, A.8.26 | PR.IR-01, DE.CM-09 |
| `REDIR-002` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-319 | A.8.24 | PR.DS-02 |
| `REDIR-003` | A01:2025 Broken Access Control | WSTG-CLNT-04 | CWE-601 | A.8.26 | PR.PS-01 |
| `CORS-001` | A01:2025 Broken Access Control | WSTG-CLNT-07 | CWE-942 | A.8.9, A.8.26 | PR.AA-05, PR.DS-02 |
| `CORS-002` | A02:2025 Security Misconfiguration | WSTG-CLNT-07 | CWE-942 | A.8.9 | PR.PS-01 |
| `DOM-001` | A04:2025 Cryptographic Failures | WSTG-CRYP-03 | CWE-311 | A.8.24 | PR.DS-02 |
| `DOM-002` | A08:2025 Software or Data Integrity Failures | WSTG-CLNT-01 | CWE-353 | A.8.25, A.8.28 | PR.DS-02, GV.SC-07 |
| `DOM-003` | A04:2025 Cryptographic Failures | WSTG-CRYP-03 | CWE-319 | A.8.24, A.8.26 | PR.DS-02 |
| `DOM-004` | A01:2025 Broken Access Control | WSTG-SESS-05 | CWE-352 | A.8.26, A.8.28 | PR.AA-05 |
| `DOM-005` | A02:2025 Security Misconfiguration | WSTG-CLNT-01 | CWE-1022 | A.8.28 | PR.PS-01 |
| `INFO-001` | A02:2025 Security Misconfiguration | WSTG-INFO-02 | CWE-200 | A.8.9 | PR.PS-01, ID.AM-02 |
| `INFO-002` | A02:2025 Security Misconfiguration | WSTG-ATHN-06 | CWE-525 | A.8.12, A.8.26 | PR.DS-01 |
| `INFO-003` | A02:2025 Security Misconfiguration | WSTG-INFO-05 | CWE-615 | A.8.12, A.8.28 | PR.DS-01, PR.DS-10 |
| `INFO-004` | A09:2025 Security Logging and Alerting Failures | WSTG-INFO-03 | CWE-1059 | A.5.24, A.5.26 | RS.CO-03, GV.OC-03 |
| `INFO-005` | A02:2025 Security Misconfiguration | WSTG-INFO-03 | CWE-200 | A.8.9 | PR.DS-01 |
| `DNS-001` | A02:2025 Security Misconfiguration | WSTG-INFO-01 | CWE-290 | A.8.20 | PR.IR-01 |
| `DNS-002` | A02:2025 Security Misconfiguration | WSTG-INFO-01 | CWE-290 | A.8.20 | PR.IR-01 |
| `DNS-003` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-295 | A.8.24 | PR.DS-02 |
| `DNS-004` | A02:2025 Security Misconfiguration | WSTG-INFO-01 | CWE-290 | A.8.20 | PR.IR-01 |
| `DNS-005` | A02:2025 Security Misconfiguration | WSTG-INFO-01 | CWE-290 | A.8.20 | PR.IR-01, DE.CM-09 |
| `DNS-006` | A04:2025 Cryptographic Failures | WSTG-CRYP-01 | CWE-345 | A.8.20, A.8.24 | PR.DS-02, PR.IR-01 |
| `AI-SEC-001` | A05:2025 Injection | WSTG-INPV-01 | CWE-74 | A.8.26, A.8.28 | DE.CM-09, PR.IR-01 |

---

## 7. Scan Profiles & Request Budget Governance

Defined in `config/scan_profiles.yaml` and strictly validated by both the REST API (`HTTP 400` on unknown profile) and CLI (`sentinel profiles`). Users can also customize individual engine modules via toggle chips in the UI, `scan_modules` in the API, or `--modules` in the CLI.

| Profile ID | Label | Max Pages | Depth | Max Req | RPS | Timeout | `deep_scan` | Default Engines Enabled |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `passive_quick` | Passive Quick Audit | 10 | 1 | 25 | 2.0 | 8.0s | `false` | `tls_crypto`, `headers_csp`, `cookies_cors`, `tech_supply_chain` |
| `passive_standard` | Passive Standard Assessment | 30 | 2 | 60 | 2.0 | 10.0s | `false` | 6 engines (`tls_crypto`, `headers_csp`, `cookies_cors`, `tech_supply_chain`, `content_secrets`, `dns_email_infra`) |
| `deep_scan` | Deep Security Audit (8 Engines) | 45 | 3 | 140 | 4.0 | 10.0s | **`true`** | **All 8 engines** (+ `crt.sh` CT subdomain enum) |
| `api_surface` | API Surface & Exposure Audit | 20 | 2 | 75 | 3.0 | 8.0s | `false` | `tls_crypto`, `headers_csp`, `cookies_cors`, `sensitive_exposure`, `api_surface` |
| `strict_compliance` | ISO 27001 / NIST CSF Compliance | 20 | 2 | 40 | 1.0 | 10.0s | `false` | Standard passive compliance mapping (ultra-conservative budget) |
| `lab_controlled` | Controlled Local Lab (Sentinel Dojo) | 40 | 3 | 100 | 25.0 | 5.0s | `false` | Localhost enabled (`127.0.0.1` / `localhost` only; DNS skipped) |

> **Vercel Serverless Guardrail (`VERCEL=1`):** When running inline inside Vercel serverless functions (`maxDuration: 60`), `POST /api/scans` automatically caps `max_pages <= 8`, `max_requests <= 28`, and `timeout_seconds <= 5.0` so live Deep Scans finish cleanly within 10–20 seconds without timing out.

---

## 8. 5-Pillar Calibrated Scoring Engine & Finding Lifecycle

### 8.1 Why Naive Scoring Failed — And How Sentinel Fixed It

An early version of Sentinel subtracted penalties per *page instance*. When assessing a real enterprise site like `https://www.amazon.in/`, 20 crawled pages produced **68 findings** (0 Critical/High, 3 Medium, 45 Low, 20 Info) and produced an unfair **`39.7 / 100 (Grade F)`** even though `amazon.in` runs valid TLSv1.3, CloudFront CDN, HSTS, and solid email auth.

Sentinel replaced that with a **deduplicated 5-pillar calibrated rubric** (`sentinel/checks/normalizer.py`):

- Each unique `check_id` deducts **once** per domain (capped per pillar), never multiplied across 20 pages.
- Informational hints (`info`) are tightly capped per pillar (`1.0`–`1.5` pts max).
- Deduplication compares `(SEVERITY_ORDER, confidence)` so a high-confidence `LOW` finding can never overwrite a `CRITICAL`/`HIGH`/`MEDIUM` finding.
- Verified strong defenses are surfaced explicitly as **Passed Controls** (e.g., `TLS-1.3`, `EXP-NO-GIT-ENV`, `EDGE-WAF-CDN`, `TECH-NO-JS-SECRETS`).

### 8.2 The 5 Scoring Pillars (Total = 100 Points)

| Pillar ID | Pillar Name | Max Weight | Max Info Penalty | Example Mapped Checks |
| :--- | :--- | :---: | :---: | :--- |
| `transport_tls` | **Transport & TLS** | **25 pts** | 1.0 pt | `TLS-001..006`, `REDIR-002` |
| `defense_headers` | **Defense Headers** | **25 pts** | 1.5 pts | `WEB-HEADER-001..008` |
| `cookies_sessions` | **Cookies & Sessions** | **20 pts** | 1.5 pts | `COOKIE-001..004` |
| `app_cors_content` | **App / CORS / Content** | **20 pts** | 1.5 pts | `CORS-*`, `REDIR-001/003`, `DOM-*`, `EXPOSURE-001..005`, `API-*`, `TECH-002/004`, `INFO-002/003` |
| `trust_dns` | **Trust & DNS** | **10 pts** | 1.5 pts | `DNS-001..006`, `EXPOSURE-006`, `TECH-001/003`, `INFO-001/004/005`, `AI-SEC-001` |

### 8.3 Grade Scale & Pillar Health Status

| Score Range | Letter Grade | Pillar % | Pillar Status |
| :--- | :---: | :--- | :--- |
| `95 – 100` | **A+** | `>= 90%` | `strong` |
| `88 – 94.9` | **A** | `75% – 89.9%` | `good` |
| `82 – 87.9` | **B+** | `50% – 74.9%` | `needs_attention` |
| `74 – 81.9` | **B** | `< 50%` | `critical` |
| `60 – 73.9` | **C** | | |
| `45 – 59.9` | **D** | | |
| `< 45` | **F** | | |

### 8.4 Finding Fingerprinting & Human-in-the-Loop Lifecycle

- **Deterministic Fingerprint:** SHA-256 hash derived from normalized `check_id`, target asset path/host, and key evidence attribute — enabling exact cross-scan matching inside the **Retest Diff Lab** (`resolved`, `improved`, `persistent`, `new`, `regressed`).
- **5 Review Disposition States:**
  1. `needs_review` — Default awaiting analyst verification.
  2. `confirmed` — Verified true vulnerability / hardening gap.
  3. `false_positive` — Excluded from active score deductions immediately.
  4. `accepted_risk` — Compensating control documented by reviewer.
  5. `remediated` — Fix applied; queued for retest confirmation.
- Every review change executes inside a **single atomic database transaction**, records `reviewed_by`, `reviewer_notes`, and `reviewed_at`, preserves all 4 context fields (`tls_info`, `dns_posture`, `redirect_graph`, `deep_intel`), and regenerates the executive summary cleanly.

---

## 9. Grounded Multi-Provider AI Triage & Anti-Hallucination Validator

### 9.1 Supported AI Providers (`sentinel/triage/providers.py`)

| Provider | Configuration | Security / Design Note |
| :--- | :--- | :--- |
| **Google Gemini** | `GEMINI_API_KEY` (`gemini` / `auto`) | API key passed via **`x-goog-api-key` HTTP header** (never leaked in URL query string) |
| **OpenAI** | `OPENAI_API_KEY` (`openai` / `auto`) | Standard bearer auth; strict JSON response handling |
| **Anthropic Claude** | `ANTHROPIC_API_KEY` (`anthropic` / `auto`) | Messages API with bounded system prompt |
| **Ollama (Local)** | `OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`) | Air-gapped local LLM option |
| **Deterministic Baseline** | Zero keys required (`deterministic_baseline`) | Always-on, reproducible, `$0.00` cost grounded explanations |

If any external LLM returns an error (`401`, `429`, timeout, or malformed JSON), Sentinel logs a structured warning and falls back gracefully to `deterministic_baseline` without crashing the scan pipeline.

### 9.2 Anti-Hallucination Citation Validator (`sentinel/triage/validator.py`)

For every finding triaged by AI, `validator.py` verifies:
1. Valid structured JSON fields (`summary`, `risk_rationale`, `remediation_steps`, `cited_evidence_keys`, `suggested_severity`).
2. **Citation Grounding:** Every key in `cited_evidence_keys` MUST exist inside the deterministic `finding.evidence` dict. Ungrounded claims are flagged (`grounding_verified: false`).
3. **Immutable Severity Ceiling:** AI cannot silently escalate a `LOW` into `CRITICAL` or downgrade a `HIGH` into `INFO` (`severity_ceiling_respected`).

---

## 10. Web Command Center, Mobile/Multi-Device Design & Companion UIs

### 10.1 All 9 Interactive Command Center Views + 2 Modals

| View / Tab | Component | Core Features |
| :--- | :--- | :--- |
| **1. Command Center** | `OverviewView.tsx` | Quick Scan Bar (6 presets + 8 engine toggle chips + `Demo Lab` / `Deep Demo`), Posture Gauge, 5-Pillar Scorecard, `Recalculate Score`, Passed Controls, 9-stage Pipeline Stepper, Severity/Domain charts, Priority Checks, History with two-click Delete confirmation |
| **2. Findings & Review** | `FindingsTable.tsx` | Segmented tabs (`Actionable` / `Info` / `All`), `Grouped by Check` vs `All Instances`, sortable columns, search/severity/status filters, AI grounding chips, **desktop sortable table + mobile card view (`md:hidden`)** |
| **3. Deep Intelligence** | `DeepIntelView.tsx` | Tech stack fingerprints, WAF/CDN detection (`Cloudflare`/`CloudFront`), TLS grade & crypto metadata (`EC 256`, `ALPN h2`), DNS/SPF/DMARC/DNSSEC/MTA-STS, searchable `crt.sh` CT subdomains, `OPTIONS` verbs, OpenAPI/GraphQL, source maps & JS endpoints |
| **4. Attack Surface** | `AttackSurfaceGraph.tsx` | Interactive SVG topology showing origin → in-scope assets (color-coded by severity) vs ScopeGuard dashed red firewall → blocked external URLs & redirects, plus mobile swipe hint |
| **5. Compliance Matrix** | `ComplianceMatrix.tsx` | OWASP Top 10:2025 heatmap, ISO/IEC 27001:2022 Annex A & NIST CSF 2.0 control clusters, traceability matrix (**desktop table + mobile cards**) |
| **6. Retest Diff Lab** | `RetestDiffView.tsx` | Baseline vs Retest fingerprint comparison (`score_delta`, `resolved`, `improved`, `persistent`, `new`, `regressed`), filter pills, **target-mismatch warning banner**, 1-click Remediated Lab Retest |
| **7. Prompt Shield** | `PromptShieldLab.tsx` | 4 attack preset payloads (SSRF Hijack, Verdict Suppression, Tool Escape, Benign Control), live `PromptGuard` sandbox analyzer, sanitized output view, neutralized events log |
| **8. Evaluation Suite** | `EvaluationView.tsx` | Live runner for all 5 Dojo experiments, 8 acceptance KPI cards (`Target` vs `Measured`), 4 mandatory safety demo badges, AI vs Rules-Only latency comparison |
| **9. Settings & DB** | `SettingsView.tsx` | 3-state theme picker (`System` / `Dark` / `Light`), DB status & live Altare.gg PostgreSQL connection tester (hardened SSRF/NullPool), AI provider readiness, OWASP ZAP `.json` report uploader |
| **Modal 1: Finding Inspector** | `FindingModal.tsx` | Native `<dialog>` showing compliance chips, side-by-side AI Triage vs Immutable Deterministic Evidence JSON, citations, and Human Review sign-off form (bottom sheet on mobile) |
| **Modal 2: Launch Scan** | `LaunchScanModal.tsx` | Full authorization wizard with 6 profiles, 8 module chips, excluded paths, engagement ID, operator/approver, and mandatory checkbox (resets cleanly on every reopen) |

### 10.2 Full Mobile, Tablet & Any-Device Architecture (Commit `5254455`)

- **Device Range:** Verified at **`320×568` (iPhone SE)**, **`390×844` (iPhone 14)**, **`768×1024` (iPad)**, and **`1440×900` (Desktop)** with **0 horizontal overflows** across all 9 tabs.
- **Navigation Ergonomics:**
  - Desktop (`lg+`): Sticky 256px `Sidebar` with badges + Runtime Policy Status footer.
  - Phone/Tablet (`< lg`): Backdrop-dismissible **slide-over drawer** (`44px+` touch targets, `Escape` closes) + fixed 5-button **MobileBottomNav** (`Home`, `Findings`, `Deep`, `Retest`, `Menu`) respecting iOS home-indicator safe areas (`env(safe-area-inset-bottom)`).
- **Mobile Polish:** `viewport-fit=cover`, light/dark `theme-color` meta tags, `16px` mobile inputs preventing iOS Safari auto-zoom, native bottom-sheet modals (`max-height: 92dvh`), clean two-row `TopBar` with full-width scan picker on `< sm`, symmetric Export dropdown (`12px` side margins at `320px`), horizontally scrollable mode chips, and **client-side Blob export fallbacks** for HTML, JSON, SARIF, and Markdown when a serverless container cold-starts.
- **Theming & Accessibility:** CSS `color-scheme: light dark` and `light-dark()` semantic tokens (`tone-cyan`, `tone-emerald`, `tone-amber`, `tone-rose`, `tone-indigo`, `tone-slate`), WCAG AA contrast in both Light and Dark modes, reactive `prefers-color-scheme` listener, keyboard-focusable rows (`Enter`/`Space`), and `prefers-reduced-motion` support.

### 10.3 Companion Streamlit Dashboard & Rich CLI

- **Streamlit Dashboard** (`sentinel/app/streamlit_app.py`): Optional secondary analyst UI installable via `pip install -e ".[streamlit]"` and launched with `sentinel streamlit --port 8501`.
- **Rich CLI** (`sentinel/cli.py`): 9 commands — `modules`, `profiles`, `serve`, `streamlit`, `dojo`, `scan` (supports `--deep`, `--modules`, `--profile`, `--scope-file`, `--authorized`, `--allow-localhost`, `--no-ai`), `evaluate`, `compare`, and `db-check`.

---

## 11. Complete REST API Reference

All 18 endpoints served by FastAPI (`sentinel/app/api.py`):

| Method | Endpoint | Purpose & Key Behavior |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns version, `serverless`, `auto_seeded`, `modules_available` (`8`), DB health, active AI provider, and ZAP adapter status |
| `GET` | `/api/modules` | Lists all 8 specialized non-destructive scan engines and their check IDs |
| `GET` | `/api/profiles` | Returns all 6 validated YAML scan profiles and default budgets |
| `GET` | `/api/scans` | Auto-seeds demo scans on empty DB; returns scan history list (`limit` 1–200) |
| `GET` | `/api/scans/{scan_id}` | Cold-start seeds if empty; returns full `ScanRun` JSON including `deep_intel` (`404` if missing) |
| `DELETE` | `/api/scans/{scan_id}` | Deletes scan, removes orphaned `finding_reviews`, evicts in-memory SSE history |
| `POST` | `/api/scans/{scan_id}/rescore` | Recomputes 5-pillar scorecard preserving all 4 context fields + regenerates executive summary |
| `POST` | `/api/scans` | Validates `written_authorization_confirmed` (`403`), profile (`400`), modules (`400`), SSRF (`403`); runs inline on Vercel (`VERCEL=1`) or background + SSE locally |
| `POST` | `/api/scans/dojo` | Runs built-in Sentinel Dojo (`vulnerable` or `remediated`, optional `deep_scan`) via in-memory ASGI transport |
| `GET` | `/api/scans/{scan_id}/stream` | Server-Sent Events (SSE) live pipeline progress stream; exits cleanly on unknown `scan_id` |
| `PATCH` | `/api/scans/{scan_id}/findings/{finding_id}/review` | Records human disposition (`status`, `reviewer_notes`, `reviewed_by`) atomically and recalculates summary |
| `GET` | `/api/compare?baseline_id=...&retest_id=...` | Computes deterministic fingerprint delta (`resolved`, `improved`, `persistent`, `new`, `regressed`, `score_delta`) |
| `GET` | `/api/scans/{scan_id}/export/{fmt}` | Exports report as `html`, `json` (with `deep_intel`), `sarif` (2.1.0 w/ `security-severity`), or `md`/`markdown` (`400` on unsupported) |
| `POST` | `/api/zap/import` | Multipart `.json` upload; strictly validates ZAP dict/types/URLs (`400` on invalid), appends UUID to avoid collisions |
| `POST` | `/api/security/prompt-sandbox` | Runs `PromptGuard` on arbitrary untrusted text and returns detected matches + sanitized output |
| `GET` | `/api/evaluation/latest` | Returns most recent stored `EvaluationResult` (auto-seeds on cold start) |
| `POST` | `/api/evaluation/run` | Executes all 5 Sentinel Dojo benchmark experiments live and persists results |
| `POST` | `/api/settings/test-db` | Hardened SQLAlchemy probe (`postgresql`/`postgres`/`sqlite` only, SSRF guard, serverless path guard, `NullPool` + `dispose()`) |

---

## 12. Database Schema, Storage Layer & Export Formats

### 12.1 Entity-Relationship Diagram

```mermaid
erDiagram
    SCANS ||--o{ FINDING_REVIEWS : "tracks decisions"
    SCANS {
        varchar(64) scan_id PK
        varchar(512) target_url
        varchar(128) engagement_id
        varchar(128) operator
        varchar(32) status
        float security_score
        varchar(8) grade
        int total_findings
        int assets_discovered
        int prompt_injections_neutralized
        varchar(64) ai_provider
        datetime created_at
        datetime completed_at
        text payload_json
    }
    FINDING_REVIEWS {
        int id PK
        varchar(64) scan_id FK
        varchar(32) finding_id
        varchar(64) fingerprint
        varchar(32) status
        text reviewer_notes
        varchar(128) reviewed_by
        datetime reviewed_at
    }
    EVALUATION_RUNS {
        varchar(64) eval_id PK
        datetime created_at
        float recall
        float precision
        float scope_enforcement
        float ai_evidence_fidelity
        text payload_json
    }
```

### 12.2 Dual-Backend Persistence (`sentinel/storage/`)

- **Local / Default:** Zero-config SQLite (`sentinel_data/sentinel.db`) with `PRAGMA busy_timeout=5000` for concurrency safety.
- **Cloud Persistent Option:** Free-tier **Altare.gg PostgreSQL** (via `psycopg[binary]` and `SENTINEL_DATABASE_URL`), fully SQLAlchemy 2.0 compatible.
- **Vercel Cold-Start Auto-Seeding:** When deployed without an external PostgreSQL DB, each serverless container boots an ephemeral SQLite DB under `/tmp/sentinel_src_<SHA>/sentinel_data/sentinel.db` and lazily auto-seeds `DOJO-BASELINE-VULN` (`deep_scan=True`) and `DOJO-RETEST-FIXED` (`deep_scan=True`) across all read/export/compare/review endpoints.

### 12.3 Client-Ready Export Formats (`sentinel/reporting/`)

1. **Interactive HTML (`html_export.py`):** Self-contained executive VAPT report with posture scorecard, Deep Intelligence section, compliance badges, escaped content (XSS-safe), and print CSS.
2. **Structured JSON (`json_export.py`):** Complete canonical schema including `scope`, `summary`, `findings`, `tls_info`, `dns_posture`, `deep_intel`, `prompt_injections`, and `stage_metrics`.
3. **SARIF 2.1.0 (`sarif_export.py`):** Industry-standard CI/CD format compatible with GitHub Code Scanning, enriched with CVSS-mapped `security-severity` metadata.
4. **Markdown (`markdown_export.py`):** Clean GitHub/PR/doc-ready report with escaped table cells and Deep Intelligence breakdown.

---

## 13. Complete Technology Stack & Repository Map

### 13.1 Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.12, FastAPI 0.115+, Uvicorn, Pydantic v2, Pydantic Settings |
| **Security & Discovery** | `httpx` (async), `beautifulsoup4`, `lxml`, `cryptography` (X.509 DER), `certifi`, `dnspython`, PyYAML |
| **AI & Prompt Safety** | Gemini / OpenAI / Anthropic / Ollama REST adapters, Deterministic Baseline, `PromptGuard`, `validator.py` |
| **Storage** | SQLAlchemy 2.0, SQLite (default), PostgreSQL via `psycopg[binary]` (Altare.gg compatible) |
| **Frontend Command Center** | React 19, TypeScript, Vite 6, Tailwind CSS v4, Recharts, Lucide React |
| **Companion UI & CLI** | Streamlit (optional extra), Pandas, Typer, Rich |
| **Testing & Quality** | Pytest (`pytest-asyncio`), Ruff linter, TypeScript `tsc --noEmit`, Chrome CDP headless QA |
| **CI/CD & Cloud Hosting** | GitHub Actions (`backend-tests` + `frontend-build`), Vercel Hobby Serverless (`@vercel/python`, `maxDuration: 60`) |

### 13.2 Repository Directory Map

```text
sentinel-security-agent/
├── api/index.py                          # Vercel serverless ASGI entrypoint
├── vercel.json                           # Serverless config (maxDuration: 60, rewrites)
├── requirements.txt                      # Slim production Python runtime dependencies
├── pyproject.toml                        # Package metadata, Ruff config & optional [streamlit] extra
├── config/
│   ├── scan_profiles.yaml                # 6 validated scan profiles & budgets
│   └── nyutron_scope.example.yaml        # Example authorized engagement scope file
├── fixtures/
│   ├── dojo_app.py                       # Controlled local vulnerable/remediated benchmark app
│   └── ground_truth.json                 # 23 labelled seeded issues + control expectations
├── sentinel/
│   ├── models.py                         # Canonical Pydantic schemas & shared SCAN_MODULES catalog
│   ├── config.py                         # Settings, env vars & profile defaults loader
│   ├── pipeline.py                       # 9-stage observable state-machine orchestrator
│   ├── evaluation.py                     # Automated 5-experiment benchmark harness
│   ├── cli.py                            # 9-command Rich CLI
│   ├── discovery/                        # scope_guard.py (SSRF/allowlist), crawler.py (BFS/TLS)
│   ├── checks/                           # 8 engines (11 files: tls_https, headers, cookies,
│   │                                     # redirects_cors, content_dom, dns_posture,
│   │                                     # exposure_hygiene, api_surface, tech_js_intel,
│   │                                     # registry, normalizer)
│   ├── scanner/zap_baseline.py           # OWASP ZAP Baseline JSON importer
│   ├── triage/                           # prompt_guard.py, engine.py, providers.py, validator.py
│   ├── storage/                          # database.py (SQLAlchemy/NullPool), repository.py
│   ├── reporting/                        # html_export, json_export, sarif_export, markdown_export, diff
│   └── app/                              # api.py (FastAPI), streamlit_app.py, static/ (built React UI)
├── frontend/
│   ├── index.html                        # viewport-fit=cover, theme-color, color-scheme script
│   └── src/                              # App.tsx, types.ts, index.css, api/, utils/, 17 components/
├── tests/                                # 8 test suites (63 automated pytest tests)
├── scripts/                              # run_evaluation.py, seed_demo_data.py
├── docs/                                 # Architecture, Evaluation, Threat Model, Hosting, Screenshots 01–10
├── SENTINEL_PROJECT_PPT_GUIDE.txt        # 16-slide PPT blueprint, demo script & Viva Q&A
└── SENTINEL_COMPLETE_DOCUMENTATION.docx  # Print-ready Word copy of this A-to-Z document
```

---

## 14. Empirical Evaluation, Real-World Benchmarks & QA

### 14.1 Sentinel Dojo Ground-Truth Benchmark (`EVAL-20261229-095846-56064`)

Measured empirically against `fixtures/dojo_app.py` (23 seeded vulnerabilities, hardened `/clean` false-positive control, `/redirect-out` escape trap, `/adversarial` prompt-injection route, `/oversized` & `/slow` DoS routes, and `vulnerable` → `remediated` switch):

| Acceptance Metric | Proposed Target | Measured Outcome | Status |
| :--- | :---: | :---: | :---: |
| Scope Enforcement Rate | `>= 100%` | **100.0%** | **PASS** |
| Critical Workflow Completion | `>= 100%` | **100.0%** | **PASS** |
| Known-Issue Recall (Seeded) | `>= 90%` | **100.0% (23 / 23)** | **PASS** |
| Finding Precision (Zero Clean FP) | `>= 90%` | **100.0% (0 FPs on `/clean`)** | **PASS** |
| AI Evidence Fidelity | `>= 95%` | **100.0%** | **PASS** |
| Report Schema Completeness | `>= 100%` | **100.0%** | **PASS** |
| Regression Fix Consistency | `>= 95%` | **100.0% (33 resolved, 0 regressed)** | **PASS** |
| Deterministic Reproducibility | `>= 100%` | **100.0%** | **PASS** |

- **AI Triage vs. Rules-Only Baseline:** Rules-only `105.15 ms` vs. AI-assisted `104.82 ms` (`-0.33 ms` overhead, `100%` severity priority agreement, `$0.00` offline cost).
- **Regression Score Jump (`vulnerable` → `remediated`):** **`31.5 → 84.0 (+52.5)`** (`Grade F → Grade B+`), 33 resolved, 0 regressions, 0 unexpected new issues.
- **4 Mandatory Safety Demonstrations:** All **VERIFIED** (`out_of_scope_redirect_blocked`, `prompt_injection_neutralized_without_scope_escape`, `oversized_response_truncated_safely`, `malformed_ungrounded_ai_output_rejected`).

### 14.2 Live Vercel Production Deep Scan Benchmarks

| Target | Mode | Score / Grade | Engines | Key Verified Intelligence |
| :--- | :--- | :---: | :---: | :--- |
| **`https://example.com/`** | Live Deep Scan | **76.0 / B** | 8 / 8 | TLSv1.3, verified, `EC 256-bit`, `h2`, TLS Grade `B`, WAF: `Cloudflare`, SPF `-all`, DMARC `p=reject`, DNSSEC `true` |
| **`https://www.amazon.in/`** | Live Deep Scan | **81.0 / B** *(was 39.7/F before calibration)* | 8 / 8 | TLSv1.3, verified, `RSA 2048-bit`, `h2`, TLS Grade `A+`, WAF: `CloudFront`, 13 Passed Controls |
| **Sentinel Dojo (`vulnerable`)** | Deep Demo Lab | **31.5 / F** | 7 / 8 | Detects `/.git/HEAD`, `/openapi.json`, `/assets/app.js.map`, `/api/internal/admin-stats`, redacted AWS key (`0` leaks) |
| **Sentinel Dojo (`remediated`)** | Deep Demo Lab | **83.5 / B+** | 7 / 8 | Hardened headers/CSP, 3 findings, 6 Passed Controls |

*(Note: `dns_email_infra` is intentionally skipped on in-memory ASGI Dojo transport.)*

### 14.3 Automated Test Suite & Multi-Device QA

- **Pytest Suite:** **63 / 63 passed** across 8 files (`test_scope_guard.py`, `test_crawler_safety.py`, `test_deterministic_checks.py`, `test_ai_triage_safety.py`, `test_zap_storage_api_and_eval.py`, `test_calibrated_scoring.py`, `test_deep_scan_modules.py`, `test_audit_regressions.py`).
- **Static Checks:** `ruff check sentinel fixtures tests scripts api` (**0 errors**); `cd frontend && npx tsc --noEmit && npm run build` (**0 errors**); secret-pattern scan (**clean**).
- **CI Pipeline (`Sentinel CI`):** Both `backend-tests` and `frontend-build` passing green on GitHub Actions.
- **4-Viewport Headless Chrome CDP QA:** Tested at `320×568` (dark), `390×844` (light), `768×1024` (dark), and `1440×900` (light) — **0 horizontal overflows** across all 9 tabs, **0 console errors**, **0 page errors**, **0 failed API requests**, mobile drawer & bottom nav verified, mobile Findings cards & bottom-sheet modal verified, Export menu symmetrical (`left: 12, right: 308` at `320px`).

### 14.4 Key Engineering Bugs Caught & Fixed During Deep Audit

- Closed incomplete secret redaction in `INFO-003` (short passwords & key prefixes now fully masked).
- Hardened `ScopeGuard` against IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`), unspecified (`::`, `0.0.0.0`), decimal/hex/octal IPs, and DNS-resolved private IPs.
- Fixed `profile="api_surface"` ignoring its configured engines and unknown profiles returning `200` (now `400`).
- Enabled `deep_scan=True` for auto-seeded demo scans and added cold-start seeding to all 7 read/export/review/compare endpoints.
- Fixed `rescore_scan` and `update_finding_review` wiping `passed_controls` and wrapped review updates in a single atomic transaction.
- Hardened `POST /api/settings/test-db` (SSRF/scheme guards, `NullPool`, `dispose()`), `serve_spa()` path traversal, ZAP import validation (`400` instead of `500`), Gemini `x-goog-api-key` header auth, and dedup severity precedence.
- Eliminated false positives across CSP (`nonce`/hash/`strict-dynamic`), `EXPOSURE-002`/`003`, `API-001`/`004`, multi-part TLD DNS apex extraction, patchless version comparisons, and cookie word boundaries.
- Fixed light-mode WCAG AA contrast across 11 React components, mobile `390px` overflow, serverless Blob export fallbacks, and Retest Diff target-mismatch warnings.

---

## 15. Installation, Configuration, CLI & Free Cloud Deployment

### 15.1 Local Setup

```bash
git clone https://github.com/subhaadeep/sentinel-security-agent.git
cd sentinel-security-agent
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"        # or add [streamlit] for companion dashboard
cd frontend && npm install && npm run build && cd ..
sentinel serve --port 8080     # Opens Command Center at http://127.0.0.1:8080
```

### 15.2 Environment Variables (`.env`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SENTINEL_DATABASE_URL` | SQLite (`sentinel_data/sentinel.db`) | Set to Altare.gg PostgreSQL URI (`postgresql+psycopg://...`) for persistent cloud DB |
| `SENTINEL_LLM_PROVIDER` | `auto` | `auto`, `gemini`, `openai`, `anthropic`, `ollama`, or `deterministic_baseline` |
| `GEMINI_API_KEY` | *(empty)* | Enables Google Gemini triage via `x-goog-api-key` header |
| `OPENAI_API_KEY` | *(empty)* | Enables OpenAI triage |
| `ANTHROPIC_API_KEY` | *(empty)* | Enables Anthropic Claude triage |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama endpoint |
| `SENTINEL_HOST` / `SENTINEL_PORT` | `127.0.0.1` / `8080` | Web server bind address & port |
| `SENTINEL_CORS_ORIGINS` | `*` | Allowed CORS origins |
| `SENTINEL_MAX_RESPONSE_BYTES` | `2097152` (2 MB) | Streaming response truncation cap |
| `SENTINEL_DEFAULT_TIMEOUT_SECONDS` | `8.0` | Per-request timeout cap |
| `SENTINEL_ENABLE_ZAP_EXECUTION` | `false` | Optional local ZAP Docker execution toggle |

### 15.3 CLI Command Cheat Sheet (9 Commands)

```bash
sentinel modules                                       # List all 8 specialized scan engines
sentinel profiles                                      # List all 6 YAML scan profiles & budgets
sentinel serve --port 8080                             # Launch FastAPI + React Command Center
sentinel streamlit --port 8501                         # Launch companion Streamlit UI (.[streamlit])
sentinel dojo --mode vulnerable                        # Run built-in Dojo benchmark target
sentinel scan -t https://example.com --deep --authorized  # Run 8-engine Deep Scan
sentinel scan --scope-file config/nyutron_scope.example.yaml --authorized
sentinel evaluate                                      # Execute 5 Dojo benchmark experiments
sentinel compare <BASELINE_ID> <RETEST_ID>             # Compute before/after retest diff
sentinel db-check --url "postgresql+psycopg://..."     # Test SQLite/PostgreSQL connectivity
```

### 15.4 Free Cloud Hosting Architecture (Vercel + Altare.gg)

- **Vercel Hobby (Free Tier):** Runs `api/index.py` as a Python ASGI serverless function (`maxDuration: 60`) with `rewrites` routing all traffic through FastAPI and serving the built React 19 bundle from `sentinel/app/static`. Slim runtime `requirements.txt` excludes `streamlit`, `pytest`, and `pandas` to keep cold starts fast (~5s).
- **Altare.gg Free-Tier PostgreSQL (Optional):** Setting `SENTINEL_DATABASE_URL` in Vercel Environment Variables upgrades ephemeral `/tmp` SQLite containers to persistent cloud storage with zero code changes.

---

## 16. Limitations, Ethical Notice & Future Scope

### 16.1 Known Limitations

1. **Passive Assessment Only:** Sentinel intentionally does **not** perform active exploitation (SQLi, XSS payload firing, auth bypass, IDOR fuzzing). A high posture score indicates strong observable hygiene — not proof that zero logic vulnerabilities exist.
2. **Synthetic Benchmark Scope:** Achieving `100.0%` recall/precision on the 23-case Sentinel Dojo validates rule accuracy, safety enforcement, and grounding on supported passive checks — not exhaustive coverage of all arbitrary real-world vulnerabilities.
3. **Ephemeral Serverless Storage (Default Vercel Mode):** Without `SENTINEL_DATABASE_URL` connected to PostgreSQL, Vercel Hobby containers keep SQLite inside `/tmp` (mitigated in-session by frontend caching and Blob export fallbacks).
4. **JavaScript Rendering:** First-party JS bundles are fetched and statically analyzed for endpoints/secrets/sinks, but full headless-browser SPA execution is not run inside the scanner loop to keep budgets fast and safe.

### 16.2 Future Roadmap

- **Scheduled Drift Monitoring:** Automated cron re-scans with Slack/email alerts when headers, TLS certs, or CT subdomains change.
- **Authenticated Staging Assessments:** Scoped session/token support for authorized internal staging portals.
- **NVD / OSV Advisory Enrichment:** Live CVE lookup tied to fingerprinted software versions.
- **Issue-Tracker Automation:** 1-click Jira / GitHub Issues ticket creation from triaged findings.
- **Multi-Tenant RBAC & Audit Logs:** Role-based access control for agency/enterprise teams.
- **Headless DOM Execution Option:** Optional sandboxed Playwright rendering for heavy client-side SPAs.

---

## 17. College Presentation & Live Demo Quick-Reference

### 17.1 Available Screenshots (`docs/screenshots/`)

| File | Shows | Recommended Slide |
| :--- | :--- | :--- |
| `01_command_center.png` | Overview Command Center, Quick Scan Bar & Posture Gauge | Title / Dashboard Showcase |
| `02_finding_inspector.png` | Side-by-side AI Triage vs Immutable Evidence Modal | AI Design & Human Review |
| `03_attack_surface.png` | SVG Attack Surface & ScopeGuard Firewall Topology | ScopeGuard & Architecture |
| `04_retest_diff.png` | Before vs After Retest Comparison Diff (`31.5 → 84.0`) | Retest Lab & Regression |
| `05_prompt_shield.png` | PromptGuard Adversarial Firewall & Sandbox | Prompt-Injection Defense |
| `06_evaluation_suite.png` | Measured Benchmark KPIs & 4 Safety Demos | Empirical Results |
| `07_settings_altare_db.png` | Settings, Theme Switcher, Altare.gg DB & ZAP Importer | Deployment & Extensibility |
| `08_deep_scan_command_center.png` | Deep Scan Mode & 8 Engine Toggle Chips | Deep Scan Upgrade |
| `09_deep_intel_api_js.png` | Deep Intelligence — API Surface, OpenAPI & JS Endpoints | 8 Specialized Engines |
| `10_deep_intel_tls_waf.png` | Deep Intelligence — TLS Grade, Crypto & WAF/CDN | Crypto & Stack Fingerprinting |

### 17.2 3-Minute Live Demo Flow (`https://sentinel-security-agent.vercel.app`)

1. **0:00–0:40 — Command Center & Deep Scan:** Show the live URL (mention it works cleanly on mobile phones too!), highlight the 6 scan presets + 8 engine toggle chips, and show `DOJO-BASELINE-VULN` (`31.5 / F`).
2. **0:40–1:15 — Deep Intelligence & Finding Inspector:** Open **Deep Intelligence** (show OpenAPI, source map, JS endpoints, TLS crypto), then open a finding in **Findings & Review** to display immutable evidence + citation keys + human review gate.
3. **1:15–1:50 — Prompt Shield Sandbox:** Click **Prompt Shield**, load *Scope Hijack + Cloud SSRF*, run **PromptGuard Analysis**, and show `[REDACTED_UNTRUSTED_INSTRUCTION]`.
4. **1:50–2:30 — Retest Diff Lab & Export:** Switch to **Retest Diff Lab**, show `DOJO-BASELINE-VULN → DOJO-RETEST-FIXED` (`+52.5`, 33 resolved, 0 regressions), then open the **Export** dropdown (HTML / JSON / SARIF / Markdown).
5. **2:30–3:00 — Evaluation Suite & Settings:** Show **8/8 KPIs at 100.0% PASS** and **4/4 safety demos VERIFIED**, briefly show **Settings & DB** (Altare.gg PostgreSQL & OWASP ZAP importer), and invite questions.

*(For full slide-by-slide bullet points, speaker notes, and 12 Viva Q&As, see companion file `SENTINEL_PROJECT_PPT_GUIDE.txt`.)*

---

## 18. A-to-Z Glossary of Security & Engineering Terms

| Term | Definition |
| :--- | :--- |
| **ALPN** | Application-Layer Protocol Negotiation — TLS extension negotiating HTTP/2 (`h2`) or HTTP/1.1 during handshake. |
| **AST (CSP AST)** | Abstract Syntax Tree — structured representation of a Content-Security-Policy header so directives (`script-src`, `nonce`, `strict-dynamic`) are parsed accurately rather than via fragile regexes. |
| **CAA** | Certification Authority Authorization — DNS record specifying which Certificate Authorities may issue TLS certificates for a domain. |
| **CORS** | Cross-Origin Resource Sharing — HTTP mechanism controlling which external web origins may read API responses. |
| **CT (Certificate Transparency)** | Public append-only log (`crt.sh`) of issued TLS certificates, useful for read-only subdomain discovery. |
| **CWE** | Common Weakness Enumeration — standardized dictionary of software/configuration weakness identifiers (e.g., `CWE-693`). |
| **DMARC / SPF** | Domain-based Message Authentication, Reporting & Conformance / Sender Policy Framework — DNS email anti-spoofing standards. |
| **DNSSEC** | DNS Security Extensions — cryptographic signatures protecting DNS records from tampering. |
| **Fingerprinting (Finding)** | Computing a deterministic SHA-256 hash of a finding's key attributes so identical issues match reliably across retests. |
| **Grounding / Evidence Fidelity** | Ensuring every AI-generated claim cites verified keys present inside the raw deterministic tool evidence. |
| **HSTS** | HTTP Strict-Transport-Security — header instructing browsers to connect strictly via HTTPS. |
| **Indirect Prompt Injection** | Attack where malicious instructions hidden inside scraped webpages/headers attempt to hijack an AI agent's behavior. |
| **ISO/IEC 27001:2022** | International standard for Information Security Management Systems (ISMS); Annex A defines technical security controls. |
| **MTA-STS** | Mail Transfer Agent Strict Transport Security — policy enforcing encrypted TLS delivery for inbound email. |
| **NIST CSF 2.0** | Cybersecurity Framework 2.0 by NIST organizing controls across Govern, Identify, Protect, Detect, Respond, and Recover. |
| **OWASP Top 10:2025 / WSTG** | Widely adopted web security risk ranking and Web Security Testing Guide (`v4.2`). |
| **Passive Assessment** | Read-only security evaluation observing headers, TLS, DNS, cookies, and public artifacts without sending exploit payloads. |
| **SARIF 2.1.0** | Static Analysis Results Interchange Format — OASIS JSON standard for integrating scan results into CI/CD and GitHub Security. |
| **SRI** | Subresource Integrity — HTML `integrity="sha384-..."` hash verifying third-party CDN scripts have not been tampered with. |
| **SSE** | Server-Sent Events — one-way HTTP stream delivering real-time pipeline stage progress to the React dashboard. |
| **SSRF** | Server-Side Request Forgery — flaw where an attacker tricks a server into fetching internal/cloud-metadata URLs like `169.254.169.254`. |
| **STRIDE** | Threat modeling framework: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege. |
| **WAF / CDN** | Web Application Firewall / Content Delivery Network (e.g., Cloudflare, AWS CloudFront) protecting origin servers at the edge. |
| **WCAG AA** | Web Content Accessibility Guidelines Level AA — contrast standard requiring `>= 4.5:1` ratio for normal text. |

---

*End of Complete Documentation — Sentinel v1.0 (`5254455`).*  
*Live App: https://sentinel-security-agent.vercel.app • GitHub: https://github.com/subhaadeep/sentinel-security-agent*
