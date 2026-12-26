# Sentinel System Architecture & Data Flow

> **Core Design Principle:** *The AI interprets evidence; deterministic tools establish observations; explicit policy controls what the agent is allowed to do.*

## 1. Constrained 9-Stage Pipeline (Fig. 5.1 Implementation)

Sentinel rejects free-running autonomous agents with unrestricted shell/network access in favor of an observable, policy-gated state machine (`sentinel/pipeline.py`):

```mermaid
flowchart TD
    A["1. Authorized Target & ScopeConfig<br/>(Written Auth Gate, Allowlist, Exclusions, Budget)"] --> B["2. ScopeGuard & Rate Scheduler<br/>(Domain/IP/SSRF Guard, Per-Hop Redirect Validator, Audit Log)"]
    B --> C["3. Bounded Discovery & TLS Collector<br/>(httpx Streaming Size Cap, Hard Timeout, robots/sitemap/HTML)"]
    C --> D["4. Deterministic Inspection Engine<br/>(TLS, Headers, Deep CSP AST, Cookies, CORS, DOM/SRI, DNS, ZAP)"]
    D --> E["5. Prompt-Injection Defense Shield<br/>(PromptGuard Scan, Untrusted Delimiters, AI-SEC-001 Telemetry)"]
    E --> F["6. Evidence Normalization & Deduplication<br/>(Canonical Finding Schema, SHA-256 Fingerprints, F-0001 IDs)"]
    F --> G["7. Bounded AI Triage<br/>(Gemini / OpenAI / Anthropic / Ollama / Deterministic Fallback)"]
    G --> H["8. Evidence-Grounding & Severity Gate<br/>(Citation Verifier, Anti-Severity-Elevation, Uncertainty Labels)"]
    H --> I["9. Human Review, Storage & Reporting<br/>(SQLite / Altare PostgreSQL, Command Center UI, HTML/JSON/SARIF/Diff)"]
```

## 2. Module Responsibilities

| Package | Responsibility | Key Safety Guarantee |
| --- | --- | --- |
| `sentinel/discovery/scope_guard.py` | Authorization gate, domain allowlist, path exclusions, SSRF/cloud-metadata IP blocking, per-hop redirect validation, request budget | Blocks non-HTTP schemes, private RFC1918/metadata IPs, excluded paths, and out-of-scope redirects before any request leaves the host |
| `sentinel/discovery/crawler.py` | Bounded BFS discovery, streaming body cap (`max_response_bytes`), wall-clock `asyncio.timeout`, TLS handshake metadata, `robots.txt`/`sitemap.xml`/`security.txt` | Uses `follow_redirects=False` and validates every redirect hop manually; truncates oversized bodies without OOM |
| `sentinel/checks/` | 8 modular deterministic non-destructive engines (`TLS-*`, `WEB-HEADER-*`, `COOKIE-*`, `REDIR-*`, `CORS-*`, `TECH-*`, `EXPOSURE-*`, `API-*`, `DNS-*`, `DOM-*`, `INFO-*`) + compliance registry | Signature-verified probes prevent SPA HTML 200 false positives; redacts raw cookies, `.env`, and JS secret tokens in stored evidence |
| `sentinel/scanner/zap_baseline.py` | OWASP ZAP Baseline JSON normalizer and opt-in approved passive runner | Normalizes external ZAP alerts into the identical canonical `Finding` schema and ScopeGuard boundary |
| `sentinel/triage/prompt_guard.py` | Scans untrusted headers, HTML comments, and bodies for indirect prompt injection; strips control tokens | Never sends raw HTML to LLMs; logs neutralized attempts as `AI-SEC-001` |
| `sentinel/triage/validator.py` | Strict JSON schema validation, evidence citation verification, anti-severity-elevation guard | LLM cannot modify `finding.severity` or invent findings; ungrounded outputs are flagged `needs_review` |
| `sentinel/storage/` | SQLAlchemy 2.0 ORM supporting local SQLite and remote PostgreSQL/MySQL (Altare.gg ready) | Strips HTML body excerpts before persistence (data minimization); logs every human review decision |
| `sentinel/reporting/` | Exports JSON, interactive HTML, SARIF 2.1.0, Markdown, and deterministic fingerprint Retest Diffs | Preserves raw evidence alongside AI explanations and explicit scope disclaimers |
| `sentinel/app/` | FastAPI REST + SSE live telemetry backend (`GET /api/modules`, `POST /api/scans`, `POST /api/scans/dojo`), React/TypeScript Command Center SPA, and companion Streamlit UI | Real-time pipeline telemetry, `VERCEL=1` serverless caps (`max_pages<=8`, `max_requests<=28`, `timeout_seconds<=5.0`), native `<dialog>` review workflow, and Prompt Shield & Evaluation labs |

## 3. Eight Modular Specialized Scan Engines

Every scan executes a deterministic subset of Sentinel's 8 non-destructive engines based on `ScopeConfig.profile`, `deep_scan`, and `scan_modules`. Setting `deep_scan=True` or `profile="deep_scan"` automatically runs all 8 engines and records executed IDs in `DeepIntel.modules_executed`.

| Module ID | Subsystem / File | Key Capabilities & Safety Controls |
| --- | --- | --- |
| `tls_crypto` | `sentinel/discovery/crawler.py` + `sentinel/checks/tls_https.py` | Parses peer DER certificates with `cryptography.x509` to extract `key_algorithm`, `key_bits`, `signature_algorithm`, and `alpn_protocol` (`selected_alpn_protocol()`), computes `tls_grade` (`A+`–`F`), and flags weak hashes (SHA-1/MD5) or RSA `<2048` bits (`TLS-006`). |
| `headers_csp` | `sentinel/checks/headers.py` | Evaluates HSTS, clickjacking defenses, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control`, and parses CSP directives via AST inspection (`WEB-HEADER-001`..`008`). |
| `cookies_cors` | `sentinel/checks/cookies.py` + `redirects_cors.py` | Classifies auth vs. preference cookies, checks `HttpOnly`/`Secure`/`SameSite`/`__Host-` (raw values redacted), audits redirect downgrades/escapes, and flags dangerous CORS headers. |
| `tech_supply_chain` | `sentinel/checks/tech_js_intel.py` | Fingerprints CDN/WAF edges, web servers, frameworks, and outdated JS libraries (`TECH-001`). Fetches up to 6 in-scope, ScopeGuard-checked, byte-capped first-party JS bundles to extract redacted secrets (`TECH-002`), internal/API route strings (`TECH-003`), risky DOM sink heuristics (`TECH-004`, marked `manual_verification`), and `//# sourceMappingURL=` references. |
| `sensitive_exposure` | `sentinel/checks/exposure_hygiene.py` | Strictly read-only, signature-verified probes preventing SPA HTML 200 false positives: `/.git/HEAD` matching `^ref:\s*refs/` (`EXPOSURE-001`), `/.env` matching `KEY=VAL` with redacted values (`EXPOSURE-002`), diagnostic/actuator routes (`EXPOSURE-003`), JS source maps containing `"sources"` & `"mappings"` (`EXPOSURE-004`), `/.DS_Store` `Bud1` / open directory listings (`EXPOSURE-005`), and valid OIDC/JWKS JSON metadata (`EXPOSURE-006`). |
| `api_surface` | `sentinel/checks/api_surface.py` | Strictly read-only `GET`/`OPTIONS` probes: dangerous `Allow` methods (`API-001`), passive CORS origin reflection & `null` origin tests (`API-002`), OpenAPI/Swagger JSON validated by `"openapi"`/`"swagger"` + `"paths"` (`API-003`), read-only GraphQL `GET ?query={__typename}` probe (`API-004`), verbose debug/stack-trace headers (`API-005`), and API rate-limit header posture (`API-006`). |
| `dns_email_infra` | `sentinel/checks/dns_posture.py` | Audits SPF (`DNS-001`), permissive `+all`/`?all` (`DNS-004`), DMARC (`DNS-002`), `p=none` monitoring-only (`DNS-005`), CAA (`DNS-003`), DNSSEC `DNSKEY`/`DS` and `_mta-sts` (`DNS-006`), plus MX/NS posture. When `deep_scan=True`, performs a bounded read-only Certificate Transparency query (`crt.sh`, 4s timeout, graceful fallback, capped at 50 deduped hosts). |
| `content_secrets` | `sentinel/checks/content_dom.py` | Checks mixed content (`DOM-001`), third-party SRI with sibling-CDN calibration (`DOM-002`), insecure password forms (`DOM-003`), CSRF token heuristics (`DOM-004`), reverse tabnabbing (`DOM-005`), banner leakage, `security.txt`, and redacted HTML secret/debug comments (`INFO-001`..`005`). |

## 4. `DeepIntel` & Extended `TLSInfo` Schema

`ScanRun.deep_intel` stores structured intelligence gathered across deep scan engines (all fields default cleanly for backward compatibility with older stored scans):

```json
{
  "tech_stack": [
    {
      "name": "nginx",
      "category": "web_server",
      "version": "1.24.0",
      "confidence": 0.9,
      "evidence": "Server: nginx/1.24.0"
    }
  ],
  "waf_cdn": ["Cloudflare"],
  "js_endpoints": ["/api/v1/profile"],
  "js_bundles_inspected": 3,
  "source_maps_found": ["https://approved.example/assets/app.js.map"],
  "api_docs_found": ["https://approved.example/openapi.json"],
  "allowed_methods": ["GET", "HEAD", "OPTIONS"],
  "graphql_endpoints": ["https://approved.example/graphql"],
  "ct_subdomains": ["api.approved.example"],
  "modules_executed": [
    "tls_crypto",
    "headers_csp",
    "cookies_cors",
    "tech_supply_chain",
    "sensitive_exposure",
    "api_surface",
    "dns_email_infra",
    "content_secrets"
  ]
}
```

`TLSInfo` adds optional cryptographic inspection fields: `key_algorithm`, `key_bits`, `signature_algorithm`, `alpn_protocol`, and `tls_grade` (`A+` / `A` / `B` / `C` / `F`).

## 5. Canonical Finding Schema (Section 5)

```json
{
  "finding_id": "F-0001",
  "asset": "https://approved.example/",
  "check_id": "WEB-HEADER-001",
  "title": "Security header not observed: Content-Security-Policy",
  "severity": "medium",
  "confidence": 0.96,
  "evidence": {
    "response_status": 200,
    "header": "Content-Security-Policy",
    "observed": false
  },
  "impact": "Potentially reduced browser-side defense in depth...",
  "recommendation": "Inventory required scripts/styles/frames and deploy a staged Content-Security-Policy...",
  "status": "needs_review",
  "source": "deterministic_check"
}
```
