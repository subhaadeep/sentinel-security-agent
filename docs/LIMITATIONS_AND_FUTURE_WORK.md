# Limitations & Future Work

## 1. Explicit Scope Boundaries & Limitations

In alignment with the Sentinel Internship Project Plan (Sections 2, 8, 9, and 12), Sentinel is a **six-week proof of concept** and deliberately avoids over-claiming security assurance:

1. **Passive Observation Only (No Active Exploitation):** Sentinel inspects observable HTTP/TLS/header/cookie/redirect/CORS/DOM/DNS configurations. Absence of findings does **not** prove an application is free of SQL injection, broken object-level authorization (BOLA/IDOR), business-logic flaws, or server-side vulnerabilities.
2. **Unauthenticated Surface Only:** By default, Sentinel assesses unauthenticated public endpoints (or controlled local labs). Authenticated workflows, role-based access control (RBAC) matrices, and multi-step state machines require explicit authenticated staging credentials and separate authorization.
3. **Client-Side SPA Rendering:** The bounded `httpx` + `BeautifulSoup` crawler analyzes server-rendered HTML, sitemaps, and observable scripts without executing arbitrary untrusted JavaScript inside a headless browser. Heavily client-rendered SPAs may expose fewer discovered links unless URLs are listed in `sitemap.xml` or imported from an approved OWASP ZAP session.
4. **Synthetic Benchmark Generalization:** Measured recall (`100.0%`) and precision (`100.0%`) are established strictly on the 23-case controlled **Sentinel Dojo** fixture for supported passive checks and must not be extrapolated as universal real-world vulnerability detection accuracy.
5. **Human Approval Mandatory:** Sentinel never makes autonomous production changes, opens automated exploitation channels, or substitutes AI summaries for raw deterministic evidence.

## 2. Roadmap & Future Extensions

- **Scheduled Drift Monitoring:** Cron-based recurring passive checks with webhook/email alerts when security headers, TLS certificates, or CORS policies regress.
- **Authenticated Staging Assessments:** Scoped test-account session handling with explicit logout/destructive-path allowlists for staging environments.
- **Threat Intelligence Enrichment:** Correlating verified software version disclosures with NVD / OSV / CISA KEV advisories (strictly grounded in CVE IDs).
- **Issue Tracker Integration:** Generating human-reviewable Jira / GitHub Issues directly from confirmed findings with attached JSON evidence and SARIF links.
- **Multi-Model Evaluation Research:** Benchmarking Gemini, OpenAI, Anthropic, and local Ollama models side-by-side on triage clarity, citation fidelity, latency, and token cost.
