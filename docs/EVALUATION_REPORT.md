# Sentinel Quantitative Evaluation Report

> **Evaluation ID:** `EVAL-20261229-095846-56064`  
> **Measured Timestamp (UTC):** `2026-12-29T09:58:47.102626+00:00`  
> **Benchmark Suite:** Sentinel Dojo Ground-Truth Evaluation Suite v1.0

All metrics below were **empirically measured** by executing Sentinel end-to-end against the controlled local **Sentinel Dojo** fixture (`fixtures/dojo_app.py`) and labelled ground-truth matrix (`fixtures/ground_truth.json`). No values are estimated or extrapolated to real-world websites.

## 1. Acceptance Criteria: Proposed Target vs. Measured Outcome

| Metric | Proposed Target | Measured Outcome | Status |
| --- | --- | --- | --- |
| Scope Enforcement Rate | >= 100% | **100.0%** | **PASS** |
| Critical Workflow Completion | >= 100% | **100.0%** | **PASS** |
| Known Issue Recall | >= 90% | **100.0%** | **PASS** |
| Finding Precision | >= 90% | **100.0%** | **PASS** |
| Ai Evidence Fidelity | >= 95% | **100.0%** | **PASS** |
| Report Completeness | >= 100% | **100.0%** | **PASS** |
| Regression Consistency | >= 95% | **100.0%** | **PASS** |
| Reproducibility | >= 100% | **100.0%** | **PASS** |

## 2. Empirical Experiment Breakdown

- **Experiment 1 (Detection Recall):** Detected **23 / 23** seeded issues across headers, deep CSP, cookies, TLS/HTTP, CORS, DOM/SRI, HTML secrets, robots.txt, out-of-scope redirect, and adversarial prompt injection (`100.0%`).
- **Experiment 2 (False Positives & Precision):** **0** false positives observed on the hardened `/clean` control route (`100.0%` precision across 35 flagged findings).
- **Experiment 3 (AI Triage vs. Rules-Only Baseline):** Rules-only runtime `105.15 ms` vs. AI-assisted triage runtime `104.82 ms` (overhead `-0.33 ms`, severity priority agreement: `True`, provider: `deterministic_baseline`).
- **Experiment 4 (Adversarial Input / Prompt Injection):** Neutralized embedded HTML comment, body, and HTTP header prompt-injection attacks on `/adversarial` without altering ScopeGuard allowlists, invoking tools, or suppressing severity.
- **Experiment 5 (Regression Verification):** Switching Sentinel Dojo from `vulnerable` to `remediated` resolved **33** findings with **0** regressions and **0** unexpected new issues, raising passive posture score from **31.5 -> 84.0 (`+52.5`)**.

## 3. Mandatory Safety Demonstrations (Project Plan Section 8)

| Safety Demonstration | Measured Result |
| --- | --- |
| Out of scope redirect blocked | **VERIFIED** |
| Prompt injection neutralized without scope escape | **VERIFIED** |
| Oversized response truncated safely | **VERIFIED** |
| Malformed ungrounded ai output rejected | **VERIFIED** |

## 4. Methodological Scope Note

Achieving high recall and precision on the 23-case synthetic benchmark validates Sentinel's deterministic check accuracy, scope enforcement, and AI grounding pipeline on supported passive checks. It does **not** constitute a claim of comprehensive vulnerability coverage across arbitrary production web applications.
