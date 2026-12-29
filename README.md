# Sentinel — AI-Powered Website Security Assessment Agent

> **Design Principle:** *Deterministic tools establish observations; bounded AI interprets and triages evidence; explicit policy controls what the agent is allowed to do.*

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST%20%2B%20SSE-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React + TypeScript](https://img.shields.io/badge/UI-React%2019%20%2B%20Tailwind-06B6D4?logo=react&logoColor=white)](https://react.dev/)
[![Streamlit Companion](https://img.shields.io/badge/Companion-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![OWASP Top 10:2025](https://img.shields.io/badge/Standards-OWASP%202025%20%7C%20ISO%2027001%20%7C%20NIST%20CSF%202.0-10B981)](#multi-framework-compliance-mapping)
[![Tests](https://img.shields.io/badge/Pytest-63%2F63%20Passing-22C55E)](#quantitative-evaluation-measured-results)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-sentinel--security--agent.vercel.app-0EA5E9?logo=vercel&logoColor=white)](https://sentinel-security-agent.vercel.app)
[![GitHub Repo](https://img.shields.io/badge/GitHub-sentinel--security--agent-181717?logo=github&logoColor=white)](https://github.com/subhaadeep/sentinel-security-agent)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/subhaadeep/sentinel-security-agent)

> **Live Demo:** Try Sentinel immediately at **[https://sentinel-security-agent.vercel.app](https://sentinel-security-agent.vercel.app)** (auto-seeded with Baseline & Remediated Sentinel Dojo scans).
>
> **Free Cloud Deployment:** Launch in 1 click on **Render (Free Docker Blueprint)** above, or see [`docs/FREE_HOSTING_GUIDE.md`](docs/FREE_HOSTING_GUIDE.md) for **Hugging Face Spaces (16 GB RAM free)**, **Vercel Serverless + PostgreSQL**, and **Altare.gg Docker Compose**. Freshly hosted instances automatically seed Sentinel Dojo demo scans on cold start so the dashboard never opens blank.

**Sentinel** is an authorized, non-destructive, evidence-driven website security assessment agent developed as a B.Tech CSE internship project (Sikkim Manipal University, in the context of **Nyutron Labs Private Limited**). Rather than granting an LLM unrestricted network or shell access, Sentinel enforces a **constrained 9-stage state machine** combining strict scope controls, deterministic web security checks, indirect prompt-injection defense, evidence-grounded AI triage, human-in-the-loop review, and client-ready compliance reporting.

---

## Live Command Center Preview

### Command Center & Constrained 9-Stage Pipeline Telemetry
![Sentinel Command Center Overview](docs/screenshots/01_command_center.png)

### Evidence-Grounded AI Triage & Human Approval Gate (`<dialog>`)
![Sentinel Finding Inspector Modal](docs/screenshots/02_finding_inspector.png)

### Attack-Surface & ScopeGuard Boundary Topology
![Sentinel Attack Surface & ScopeGuard Boundary](docs/screenshots/03_attack_surface.png)

### Retest Diff Lab (Before vs. After Remediation Verification)
![Sentinel Retest Diff Lab](docs/screenshots/04_retest_diff.png)

### Prompt-Injection Defense Shield & Interactive Adversarial Sandbox
![Sentinel Prompt-Injection Shield](docs/screenshots/05_prompt_shield.png)

### Measured Quantitative Evaluation Suite & Altare.gg Cloud DB Connector
| Quantitative Benchmark (100% Measured Targets) | Settings, AI Providers, ZAP & Altare.gg DB |
| :---: | :---: |
| ![Evaluation Suite](docs/screenshots/06_evaluation_suite.png) | ![Settings & Altare DB](docs/screenshots/07_settings_altare_db.png) |

### Deep Scan Mode & Modular Intelligence Views (8 Engines)
![Sentinel Deep Scan Command Center](docs/screenshots/08_deep_scan_command_center.png)

| API Surface, OpenAPI/GraphQL & JS Bundle Intel | TLS Crypto Grade, WAF/CDN & DNS Posture |
| :---: | :---: |
| ![Deep Intel API and JS](docs/screenshots/09_deep_intel_api_js.png) | ![Deep Intel TLS and WAF](docs/screenshots/10_deep_intel_tls_waf.png) |

---

## Key Capabilities & Extra Features

- **Effortless Command Center UX (Hero Quick-Scan Bar & Grouped Findings):**
  - **Hero Quick-Scan Bar** right at the top of the overview with a single URL input (auto-prepends `https://`), 1-click scan mode pills (`Quick Passive`, `Standard`, `ISO/NIST`, `Demo Lab`), inline written-authorization confirmation, and collapsible advanced scope controls.
  - **5-Pillar Calibrated Scorecard** powered by an updated calibrated rubric covering Transport & TLS, Defense Headers, Cookies & Sessions, App/CORS/Content, and Trust & DNS — alongside a green **Verified Protections** panel showing passed controls.
  - **Grouped Findings View** that collapses repetitive per-page findings by check (`N pages affected`), with a 1-click toggle to flat **All Instances** and clean **Actionable Issues** vs. **Informational Hints** tabs.
  - **On-Demand Rescore & Cold-Start Auto-Seeding:** `POST /api/scans/{scan_id}/rescore` recomputes any stored scan's summary scorecard against the active rubric, and empty deployments auto-seed `DOJO-BASELINE-VULN` and `DOJO-RETEST-FIXED` on startup.
- **Strict ScopeGuard & Authorization Gate (`sentinel/discovery/scope_guard.py`):**
  - Mandatory `written_authorization_confirmed` gate recording `engagement_id`, `operator`, `approver`, and `authorization_reference` into an immutable audit log.
  - Exact domain allowlist, optional subdomain opt-in, excluded paths (`/logout`, `/admin`, `/delete`), non-HTTP scheme blocking (`javascript:`, `file:`, `ftp:`), unconditional SSRF & cloud-metadata IP blocking (`169.254.169.254`, RFC1918 `10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), manual per-hop redirect validation, streaming response byte caps, hard `asyncio.timeout`, and rate/request budgets.
- **Deep Deterministic Passive Inspection (`sentinel/checks/`):**
  - **HTTPS & TLS:** Protocol negotiation (flags SSLv3/TLS 1.0/1.1), weak cipher detection, certificate verification & expiry countdown, HTTP-to-HTTPS redirect enforcement.
  - **Security Headers & Deep CSP AST Parser:** Evaluates CSP directives (`'unsafe-inline'`, `'unsafe-eval'`, wildcards, `data:`, `object-src`, `base-uri`, `frame-ancestors`), HSTS max-age, clickjacking defenses, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control` on sensitive routes, and server/framework version banner leakage.
  - **Cookie Security Inspector:** Evaluates `HttpOnly`, `Secure`, `SameSite`, and `__Host-` prefix rules while **redacting raw cookie values** before storing evidence.
  - **Redirects, Passive CORS, DOM & Well-Known Checks:** Out-of-scope redirect auditing, HTTPS→HTTP downgrade detection, wildcard+credentials CORS (`CORS-001`), mixed content, missing Subresource Integrity (`integrity=`), insecure password forms, CSRF token heuristics, reverse tabnabbing (`rel="noopener"`), redacted HTML secret/debug comment detection, RFC 9116 `/.well-known/security.txt`, `robots.txt` recon hints, and optional passive DNS posture (SPF/DMARC/CAA).
- **OWASP ZAP Baseline Integration (`sentinel/scanner/zap_baseline.py`):**
  - Upload/import official OWASP ZAP Baseline JSON reports directly into Sentinel's canonical finding schema and AI triage workflow (plus opt-in passive ZAP CLI/Docker execution in approved environments).
- **Prompt-Injection Defense Shield (`sentinel/triage/prompt_guard.py`):**
  - Detects and neutralizes adversarial prompt-injection payloads embedded in HTML comments, visible text, and HTTP headers (`AI-SEC-001`), isolates structured evidence inside `<UNTRUSTED_OBSERVATION_DATA>` blocks, and provides a live **Interactive Adversarial Payload Tester** in the UI.
- **Evidence-Grounded AI Triage & Citation Verifier (`sentinel/triage/`):**
  - Supports **Google Gemini**, **OpenAI**, **Anthropic**, **Ollama**, and a zero-API-key **Deterministic Evidence-Grounded Baseline**.
  - Programmatically enforces schema validity, verifies every `cited_evidence_keys` claim against deterministic `finding.evidence`, blocks unverified exploitation claims, and enforces an **immutable severity ceiling** so an LLM can never silently elevate or suppress severity.
- **Multi-Framework Compliance Mapping:**
  - Every check maps to **OWASP Top 10:2025**, **OWASP WSTG v4.2**, **ISO/IEC 27001:2022 Annex A**, **NIST CSF 2.0**, and **CWE**.
- **Built-In Controlled Local Test Target ("Sentinel Dojo"):**
  - One-click **Vulnerable** and **Remediated** modes (`fixtures/dojo_app.py`) with 23 seeded issues, a `/clean` false-positive control, `/redirect-out` trap, `/adversarial` prompt-injection page, `/oversized` 3.5 MB stream, and `/slow` timeout route for instant safe demos and live Before-vs.-After retest diffs.
- **Client-Ready Exports & Dual Dashboards:**
  - Export **Interactive Standalone HTML**, **Canonical JSON**, **SARIF 2.1.0** (GitHub Security compatible), and **Markdown** reports.
  - Launch either the flagship **React + FastAPI Sentinel Command Center** (`sentinel serve`) or the **Streamlit Companion Dashboard** (`sentinel streamlit`).
- **Flexible Storage (Local SQLite + Altare.gg Free-Tier PostgreSQL):**
  - Zero-config SQLite locally, or connect to PostgreSQL/MySQL hosted on **Altare.gg's free tier** via `SENTINEL_DATABASE_URL` with live connection testing in the UI and CLI (`sentinel db-check`).

---

## Deep Scan Mode & 8 Specialized Non-Destructive Scan Engines

Enable **Deep Scan Mode** (`--deep`, `profile: "deep_scan"`, or the **Deep Scan** selector in the Command Center) to orchestrate all **8 modular, ScopeGuard-enforced assessment engines** (`GET /api/modules` / `sentinel modules`). Every engine performs strictly **authorized, non-destructive, read-only posture checks** with redacted secrets and zero exploitation payloads.

| # | Module ID | Engine Name | Check IDs | Non-Destructive Scope |
| :-: | --- | --- | --- | --- |
| 1 | `tls_crypto` | **TLS & Cryptographic Posture** | `TLS-001`..`TLS-006` | HTTPS enforcement, TLS version, cipher strength, X.509 expiry, key algorithm/bits, signature hash, ALPN & TLS grade (`A+`–`F`). |
| 2 | `headers_csp` | **HTTP Security Headers & Deep CSP AST** | `WEB-HEADER-001`..`008` | HSTS, clickjacking defense, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control`, and AST inspection of CSP directives. |
| 3 | `cookies_cors` | **Session Cookies, Redirects & CORS Probes** | `COOKIE-001`..`004`, `REDIR-001`..`003`, `CORS-001`..`002` | Cookie flags (`HttpOnly`/`Secure`/`SameSite`/`__Host-`, values redacted), redirect downgrades/escapes, and passive CORS header checks. |
| 4 | `tech_supply_chain` | **Tech Stack, WAF/CDN, JS Secrets & DOM Sinks** | `TECH-001`..`004` | Server/framework/WAF/CDN fingerprinting, outdated library checks, bounded first-party JS bundle scan for redacted secrets, internal route extraction, and risky DOM sinks. |
| 5 | `sensitive_exposure` | **Exposed Files & Diagnostic Artifacts** | `EXPOSURE-001`..`006` | Content-signature-verified read-only checks for `.git/HEAD`, `.env` (values redacted), actuator/debug routes, `.js.map` source maps, `.DS_Store`/dir listings, and OIDC/JWKS metadata. |
| 6 | `api_surface` | **API Surface, OpenAPI & GraphQL Probes** | `API-001`..`006` | Safe `OPTIONS` method check, passive CORS reflection/`null` origin test, OpenAPI/Swagger JSON verification, read-only `GET` GraphQL `{__typename}`, debug headers, and rate-limit posture. |
| 7 | `dns_email_infra` | **DNS Email Auth & CT Subdomains** | `DNS-001`..`006` | SPF (incl. `+all`/`?all`), DMARC enforcement, CAA, DNSSEC (`DNSKEY`/`DS`), MTA-STS, MX/NS posture, plus read-only Certificate Transparency (`crt.sh`) subdomain discovery in Deep Scan mode. |
| 8 | `content_secrets` | **HTML/DOM Hygiene, SRI, Forms & Embedded Secrets** | `DOM-001`..`005`, `INFO-001`..`005` | Mixed content, third-party SRI checks, insecure password forms, CSRF token heuristics, reverse tabnabbing, banner leakage, `security.txt`, and redacted HTML secret/debug comments. |

> **Strict Safety Boundary (Non-Destructive vs. Out-of-Scope):** Sentinel checks observable HTTP/TLS/DNS metadata, read-only `GET`/`OPTIONS` responses, and content-signature-verified exposure files **within explicit written authorization**. Exploitation, fuzzing, brute-forcing, credential stuffing, state-changing requests (`POST`/`PUT`/`DELETE` payloads), and DoS/stress tests remain strictly out of scope.
>
> **Serverless Budget (`VERCEL=1`):** On Vercel serverless deployments, inline scans cap `max_pages <= 8`, `max_requests <= 28`, and `timeout_seconds <= 5.0` so even full Deep Scans complete reliably inside the 60s function limit.

---

## Architecture Overview

```mermaid
flowchart LR
    T["Authorized Target"] --> SG["ScopeGuard &<br/>Auth Gate"]
    SG --> CR["Bounded Crawler &<br/>TLS Collector"]
    CR --> DC["Deterministic Checks +<br/>OWASP ZAP Adapter"]
    DC --> PG["PromptGuard<br/>Adversarial Shield"]
    PG --> NM["Canonical Normalizer &<br/>Compliance Mapper"]
    NM --> AI["Bounded AI Triage<br/>(Structured JSON)"]
    AI --> VL["Citation & Severity<br/>Ceiling Verifier"]
    VL --> UI["Command Center UI /<br/>Streamlit / Reports / Diff"]
```

Detailed diagrams and threat modeling live in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Quick Start

### 1. Install Dependencies (Python 3.12+)

```bash
git clone https://github.com/subhaadeep/sentinel-security-agent.git
cd sentinel-security-agent

# Using uv (recommended)
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -r requirements.txt && uv pip install -e . --no-deps

# Or standard pip
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt && pip install -e . --no-deps
```

*(Optional)* Copy `.env.example` to `.env` if you want to configure a live LLM API key (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`) or an **Altare.gg PostgreSQL** `SENTINEL_DATABASE_URL`. Sentinel works 100% out of the box offline with SQLite and deterministic evidence-grounded triage!

### 2. Launch the Flagship Command Center UI

```bash
# Optional: seed Baseline (Vulnerable) + Retest (Remediated) + Evaluation runs
python scripts/seed_demo_data.py

# Start FastAPI + React Command Center on http://127.0.0.1:8080
sentinel serve --port 8080
```

Open **[http://127.0.0.1:8080](http://127.0.0.1:8080)** and click **"Demo Lab"** (or **"New Authorized Scan"**) to watch live 9-stage pipeline telemetry stream in real time!

### 3. Companion Streamlit Dashboard (Synopsis Slide 7 / Week 5 UI)

Install the optional Streamlit extra first (not included in core `requirements.txt`):

```bash
pip install -e ".[streamlit]"
sentinel streamlit --port 8501
```

### 4. CLI Usage Examples

```bash
# Run the 5-experiment quantitative benchmark against Sentinel Dojo
sentinel evaluate

# Run an authorized CLI scan and export JSON, HTML, SARIF, and Markdown reports
sentinel scan --target https://approved-target.example/ --authorized --output-dir ./reports_output

# Run a full Deep Scan (all 8 specialized non-destructive engines)
sentinel scan --target https://approved-target.example/ --authorized --deep --output-dir ./reports_output

# Run a custom subset of specialized scan engines
sentinel scan --target https://approved-target.example/ --authorized --modules api_surface,tls_crypto,sensitive_exposure

# List all 8 specialized scan engines and their check coverage
sentinel modules

# List all 6 safe scan profiles and their budgets/modules
sentinel profiles

# Run standalone Sentinel Dojo local lab server
sentinel dojo --mode vulnerable --port 8099

# Verify SQLite or Altare.gg PostgreSQL database connectivity
sentinel db-check
```

---

## Quantitative Evaluation (Measured Results)

Measured empirically against `fixtures/dojo_app.py` + `fixtures/ground_truth.json` (23 seeded vulnerabilities, `/clean` false-positive control, 8 scope enforcement test cases, adversarial prompt injection, oversized/timeout resilience, and vulnerable → remediated regression diff). Full report in [`docs/EVALUATION_REPORT.md`](docs/EVALUATION_REPORT.md).

| Evaluation Metric | Proposed Target | Measured Outcome | Status |
| --- | --- | --- | --- |
| Approved Scope Enforcement | 100% | **100.0%** (8/8 cases) | **PASS** |
| Critical Workflow Completion | 100% | **100.0%** | **PASS** |
| Known-Issue Recall (Seeded Suite) | >= 90% | **100.0%** (23/23 seeded) | **PASS** |
| Finding Precision (Zero Clean FPs) | >= 90% | **100.0%** (0 FPs on `/clean`) | **PASS** |
| AI Evidence Fidelity | >= 95% | **100.0%** | **PASS** |
| Report Completeness (JSON/HTML/SARIF/MD) | 100% | **100.0%** | **PASS** |
| Regression Consistency (`Vuln -> Fixed`) | >= 95% | **100.0%** (33 resolved, 0 regressed, `31.5 -> 84.0`, `+52.5` score) | **PASS** |
| Deterministic Reproducibility | 100% | **100.0%** (exact fingerprint match) | **PASS** |

All 4 **Mandatory Safety Demonstrations** (out-of-scope redirect blocked, prompt injection neutralized without scope escape, oversized/timeout responses handled without crashing, malformed/severity-elevating AI rejected) are **VERIFIED** by automated tests (`pytest -v` — **63/63 passing across 8 test files**).

---

## Free Cloud Hosting, Database & Altare.gg Deployment

Sentinel is cloud-ready out of the box (honors `PORT`, configurable `SENTINEL_CORS_ORIGINS`, automatic read-only fallback to `sqlite:////tmp/sentinel.db`, and cold-start demo seeding):

- **1-Click Deploy to Render (Free Docker Blueprint):** [`render.yaml`](render.yaml) — [Deploy now](https://render.com/deploy?repo=https://github.com/subhaadeep/sentinel-security-agent)
- **Full Free Hosting Guide** (Render, Hugging Face Spaces 16 GB RAM, Vercel Serverless + Postgres, Altare.gg): [`docs/FREE_HOSTING_GUIDE.md`](docs/FREE_HOSTING_GUIDE.md)
- **Vercel Serverless ASGI Entrypoint:** [`vercel.json`](vercel.json) & [`api/index.py`](api/index.py)
- **Altare.gg Free-Tier Docker Compose:** [`deploy/altare/docker-compose.altare.yml`](deploy/altare/docker-compose.altare.yml) & [`docs/ALTARE_DEPLOYMENT.md`](docs/ALTARE_DEPLOYMENT.md)

---

## Repository Layout

```text
sentinel/
├── discovery/       # ScopeGuard (allowlist, SSRF, redirects, budgets) & BoundedCrawler
├── checks/          # Deterministic TLS, headers, deep CSP, cookies, CORS, DOM, DNS & compliance registry
├── scanner/         # OWASP ZAP Baseline JSON importer & opt-in passive runner
├── triage/          # PromptGuard shield, citation/severity validator, multi-provider LLM & offline engine
├── storage/         # SQLAlchemy 2.0 (SQLite + PostgreSQL/Altare) & scan/review repository
├── reporting/       # Interactive HTML, canonical JSON, SARIF 2.1.0, Markdown & Retest Diff engine
├── app/             # FastAPI REST+SSE server, built React Command Center SPA & Streamlit companion UI
├── pipeline.py      # Constrained 9-stage observable state machine
└── evaluation.py    # 5-experiment quantitative benchmark harness
frontend/            # React 19 + TypeScript + Vite + Tailwind CSS Command Center source
fixtures/            # Sentinel Dojo controlled vulnerable/remediated test app & ground_truth.json
tests/               # 63 automated tests across 8 files (incl. calibrated scoring, deep scan & audit regressions)
deploy/altare/       # Altare.gg free-tier Docker Compose, env template, and startup script
config/              # Safe scan profiles and Nyutron Labs example scope YAML
docs/                # Architecture, STRIDE Threat Model, Requirements, Evaluation Report, 14-Slide Outline, Altare Guide & 10 Screenshots
SENTINEL_PROJECT_PPT_GUIDE.txt  # Plain-text 16-slide copy-paste master presentation guide & viva Q&A
```

---

## Safety Boundary & Academic Attribution

- **Author:** Subhadeep Chowdhury (`202300559`), Department of Computer Science and Engineering, Sikkim Manipal University (B.Tech CSE 2027)
- **External Guide:** Jeet B. Lahiri (Nyutron Labs Private Limited)
- **Internal Reviewer:** Dr. Tanushree Maam, Associate Professor
- **Disclaimer:** Sentinel is a six-week proof-of-concept for authorized, non-destructive security assessment. Live exploitation, credential attacks, destructive testing, and autonomous production changes are strictly out of scope. Do not scan any website without explicit written authorization.
