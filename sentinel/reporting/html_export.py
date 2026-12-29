"""Self-contained, executive-grade interactive HTML VAPT report exporter."""

from __future__ import annotations

import html
import json

from sentinel.models import ScanRun

SEV_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#94a3b8",
}


def _e(val: object) -> str:
    return html.escape("" if val is None else str(val))


def export_html_report(scan: ScanRun) -> str:
    """Render a standalone, print-friendly, interactive HTML security assessment report."""
    sev = scan.summary.severity_counts
    score = scan.summary.security_score
    grade = scan.summary.grade
    ring_dash = round(2 * 3.14159 * 54, 2)
    ring_offset = round(ring_dash * (1 - score / 100.0), 2)
    score_color = "#10b981" if score >= 74 else ("#eab308" if score >= 60 else "#ef4444")

    pillar_status_colors = {
        "strong": "#10b981",
        "good": "#06b6d4",
        "needs_attention": "#eab308",
        "critical": "#ef4444",
    }
    pillar_cards = []
    for p in scan.summary.pillar_scores:
        p_color = pillar_status_colors.get(p.status, "#94a3b8")
        p_label = p.status.replace("_", " ").title()
        pillar_cards.append(
            f"""
            <div class="pillar-card">
              <div class="pillar-head">
                <strong>{_e(p.name)}</strong>
                <span class="sev-pill" style="background:{p_color}22;color:{p_color};border:1px solid {p_color}55;margin-right:0">{_e(p_label)}</span>
              </div>
              <div class="pillar-score">{p.score} <span class="muted">/ {p.max_score} ({p.percentage:.0f}%)</span></div>
              <div class="pillar-bar"><div class="pillar-fill" style="width:{min(100.0, max(0.0, p.percentage)):.1f}%;background:{p_color}"></div></div>
            </div>
            """
        )
    pillars_html = (
        f'<section class="panel"><h2>5-Pillar Passive Security Scorecard</h2><div class="pillar-grid">{"".join(pillar_cards)}</div></section>'
        if pillar_cards
        else ""
    )

    passed_items = []
    for c in scan.summary.passed_controls:
        passed_items.append(
            f"""
            <div class="passed-item">
              <span class="passed-icon">&#10003;</span>
              <div>
                <strong>{_e(c.title)}</strong> <span class="chip">{_e(c.pillar.replace('_', ' '))}</span>
                <div class="tiny">{_e(c.detail)}</div>
              </div>
            </div>
            """
        )
    passed_html = (
        f'<section class="panel"><h2>Verified Protections ({len(passed_items)})</h2><div class="passed-grid">{"".join(passed_items)}</div></section>'
        if passed_items
        else ""
    )

    di = scan.deep_intel
    tls = scan.tls_info
    has_deep_intel = bool(
        di.modules_executed
        or di.tech_stack
        or di.waf_cdn
        or di.js_endpoints
        or di.source_maps_found
        or di.api_docs_found
        or di.allowed_methods
        or di.graphql_endpoints
        or di.ct_subdomains
        or (tls and (tls.tls_grade or tls.key_algorithm or tls.alpn_protocol))
    )
    deep_intel_html = ""
    if has_deep_intel:
        tls_summary_bits = []
        if tls:
            if tls.tls_grade:
                tls_summary_bits.append(f"Grade <strong>{_e(tls.tls_grade)}</strong>")
            if tls.protocol_version:
                tls_summary_bits.append(_e(tls.protocol_version))
            if tls.key_algorithm:
                bits_label = f"-{tls.key_bits}" if tls.key_bits else ""
                tls_summary_bits.append(_e(f"{tls.key_algorithm}{bits_label}"))
            if tls.signature_algorithm:
                tls_summary_bits.append(_e(tls.signature_algorithm))
            if tls.alpn_protocol:
                tls_summary_bits.append(f"ALPN <code>{_e(tls.alpn_protocol)}</code>")
        tls_line = " &bull; ".join(tls_summary_bits) if tls_summary_bits else "Not inspected"

        mods_html = " ".join(f"<span class='chip chip-alt'>{_e(m)}</span>" for m in di.modules_executed) or "<span class='muted'>None</span>"
        tech_html = " ".join(
            f"<span class='chip'>{_e(t.name)}{_e(' ' + t.version if t.version else '')} <span class='muted'>({_e(t.category)})</span></span>"
            for t in di.tech_stack
        ) or "<span class='muted'>None fingerprinted</span>"
        waf_html = " ".join(f"<span class='ground-ok'>{_e(w)}</span>" for w in di.waf_cdn) or "<span class='muted'>None detected</span>"
        methods_html = " ".join(f"<code class='cid'>{_e(m)}</code>" for m in di.allowed_methods) or "<span class='muted'>Not probed</span>"
        api_docs_html = "".join(f"<li><code>{_e(u)}</code></li>" for u in di.api_docs_found) or "<li class='muted'>None exposed</li>"
        gql_html = "".join(f"<li><code>{_e(u)}</code></li>" for u in di.graphql_endpoints) or "<li class='muted'>None detected</li>"
        maps_html = "".join(f"<li><code>{_e(u)}</code></li>" for u in di.source_maps_found) or "<li class='muted'>None exposed</li>"
        js_ep_html = " ".join(f"<code class='cid'>{_e(ep)}</code>" for ep in di.js_endpoints[:20]) or "<span class='muted'>None extracted</span>"
        ct_html = " ".join(f"<span class='chip'>{_e(sub)}</span>" for sub in di.ct_subdomains[:25]) or "<span class='muted'>Not queried / none observed</span>"

        deep_intel_html = f"""
        <section class="panel">
          <h2>Deep Intelligence &amp; Attack Surface Profile</h2>
          <p class="tiny" style="margin-bottom:10px"><strong>Modules Executed ({len(di.modules_executed)}):</strong> {mods_html}</p>
          <p class="tiny" style="margin-bottom:14px"><strong>TLS Cryptography:</strong> {tls_line}</p>
          <div class="grid-2" style="margin-bottom:12px">
            <div>
              <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin-bottom:6px">Technology Stack</div>
              <div>{tech_html}</div>
              <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin:12px 0 6px">WAF / CDN Edge</div>
              <div>{waf_html}</div>
              <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin:12px 0 6px">Allowed HTTP Methods</div>
              <div>{methods_html}</div>
            </div>
            <div>
              <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin-bottom:4px">API Docs / OpenAPI</div>
              <ul style="margin:0 0 10px 18px;padding:0;font-size:12px">{api_docs_html}</ul>
              <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin-bottom:4px">GraphQL Endpoints</div>
              <ul style="margin:0 0 10px 18px;padding:0;font-size:12px">{gql_html}</ul>
              <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin-bottom:4px">Source Maps Found ({di.js_bundles_inspected} JS bundle(s) inspected)</div>
              <ul style="margin:0 0 4px 18px;padding:0;font-size:12px">{maps_html}</ul>
            </div>
          </div>
          <div style="margin-bottom:10px">
            <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin-bottom:6px">JS-Discovered Endpoints ({len(di.js_endpoints)})</div>
            <div>{js_ep_html}</div>
          </div>
          <div>
            <div class="label" style="font-size:11px;text-transform:uppercase;color:var(--muted);margin-bottom:6px">CT Subdomains ({len(di.ct_subdomains)})</div>
            <div>{ct_html}</div>
          </div>
        </section>
        """

    owasp_rows = ""
    for cat, count in sorted(
        scan.summary.compliance_frameworks.get("owasp_top10_2025", {}).items(),
        key=lambda x: -x[1],
    ):
        owasp_rows += f"<tr><td>{_e(cat)}</td><td><strong>{count}</strong></td></tr>"
    if not owasp_rows:
        owasp_rows = "<tr><td colspan='2'>No OWASP Top 10:2025 findings observed</td></tr>"

    iso_tags = " ".join(
        f"<span class='chip'>ISO {_e(k)} ({v})</span>"
        for k, v in sorted(scan.summary.compliance_frameworks.get("iso27001_2022", {}).items())
    )
    nist_tags = " ".join(
        f"<span class='chip chip-alt'>NIST {_e(k)} ({v})</span>"
        for k, v in sorted(scan.summary.compliance_frameworks.get("nist_csf_2", {}).items())
    )

    finding_cards = []
    for f in scan.findings:
        color = SEV_COLORS.get(f.severity.value, "#94a3b8")
        ev_json = _e(json.dumps(f.evidence, indent=2))
        triage_html = ""
        if f.ai_triage:
            steps = "".join(f"<li>{_e(s)}</li>" for s in f.ai_triage.remediation_steps)
            badge = (
                "<span class='ground-ok'>Evidence Grounded</span>"
                if f.ai_triage.grounding_verified
                else "<span class='ground-warn'>Flagged for Review</span>"
            )
            triage_html = f"""
            <div class="triage-box">
              <div class="triage-head">
                <strong>AI Triage ({_e(f.ai_triage.provider)})</strong>
                {badge}
                <span class="chip">{_e(f.ai_triage.uncertainty_label.value)}</span>
              </div>
              <p>{_e(f.ai_triage.explanation)}</p>
              <p class="muted"><strong>Contextual Impact:</strong> {_e(f.ai_triage.contextual_impact)}</p>
              <ol>{steps}</ol>
              <p class="tiny">Cited Evidence Keys: <code>{_e(', '.join(f.ai_triage.cited_evidence_keys))}</code> | Uncertainty: {_e(f.ai_triage.uncertainty_notes)}</p>
            </div>
            """
        finding_cards.append(
            f"""
            <article class="finding-card" data-severity="{_e(f.severity.value)}">
              <header class="finding-head">
                <div>
                  <span class="sev-pill" style="background:{color}22;color:{color};border:1px solid {color}55">{_e(f.severity.value.upper())}</span>
                  <code class="fid">{_e(f.finding_id)}</code>
                  <code class="cid">{_e(f.check_id)}</code>
                  <strong>{_e(f.title)}</strong>
                </div>
                <div class="meta-right">
                  <span>Confidence: <strong>{int(round(f.confidence * 100))}%</strong></span>
                  <span class="chip">{_e(f.status.value)}</span>
                </div>
              </header>
              <div class="finding-sub">
                <span><strong>Asset:</strong> <code>{_e(f.asset)}</code></span>
                <span><strong>OWASP:</strong> {_e(f.compliance.owasp_top10_2025)} ({_e(f.compliance.owasp_wstg)})</span>
                <span><strong>CWE:</strong> {_e(f.compliance.cwe_id)}</span>
              </div>
              <p>{_e(f.impact)}</p>
              {triage_html}
              <details>
                <summary>Inspect Deterministic Raw Evidence (Immutable)</summary>
                <pre>{ev_json}</pre>
              </details>
            </article>
            """
        )

    findings_html = "\n".join(finding_cards) if finding_cards else "<p class='empty'>No passive security findings observed in scanned scope.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light dark" />
  <title>Sentinel VAPT Report — {_e(scan.scope.target_url)}</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: light-dark(#f8fafc, #070b14);
      --surface: light-dark(#ffffff, #0f172a);
      --surface-2: light-dark(#f1f5f9, #162033);
      --border: light-dark(#e2e8f0, #1e293b);
      --text: light-dark(#0f172a, #e2e8f0);
      --muted: light-dark(#475569, #94a3b8);
      --accent: #06b6d4;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      padding: 28px;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    .hero {{
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 24px;
      align-items: center;
      background: linear-gradient(135deg, #0b132b, #111f3f 60%, #0e2a3b);
      color: #f8fafc;
      padding: 28px 32px;
      border-radius: 16px;
      margin-bottom: 22px;
      border: 1px solid #1e3a5f;
    }}
    .hero h1 {{ margin: 0 0 6px; font-size: 26px; letter-spacing: -0.02em; }}
    .hero .sub {{ color: #94a3b8; font-size: 13px; }}
    .hero code {{ color: #38bdf8; background: #0f172a99; padding: 2px 7px; border-radius: 6px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 22px; }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
    .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
    .grid-2 {{ display: grid; grid-template-columns: 1.2fr 1fr; gap: 18px; margin-bottom: 22px; }}
    @media (max-width: 800px) {{ .grid-2 {{ grid-template-columns: 1fr; }} .hero {{ grid-template-columns: 1fr; }} }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 18px;
    }}
    .panel h2 {{ margin: 0 0 12px; font-size: 16px; }}
    .filter-bar {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }}
    .filter-btn {{
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 6px 12px;
      border-radius: 999px;
      cursor: pointer;
      font-size: 12px;
      font-weight: 600;
    }}
    .filter-btn.active {{ background: var(--accent); color: #04131c; border-color: var(--accent); }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      margin-bottom: 14px;
    }}
    .finding-head {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }}
    .sev-pill {{ font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; margin-right: 6px; }}
    .fid, .cid {{ font-size: 12px; background: var(--surface-2); padding: 2px 6px; border-radius: 5px; margin-right: 5px; }}
    .finding-sub {{ display: flex; gap: 14px; flex-wrap: wrap; font-size: 12px; color: var(--muted); margin-bottom: 10px; }}
    .triage-box {{
      background: var(--surface-2);
      border-left: 3px solid var(--accent);
      padding: 12px 14px;
      border-radius: 8px;
      margin: 12px 0;
    }}
    .triage-head {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; font-size: 13px; }}
    .ground-ok {{ background: #10b98122; color: #10b981; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
    .ground-warn {{ background: #f59e0b22; color: #f59e0b; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
    .chip {{ display: inline-block; background: var(--surface-2); border: 1px solid var(--border); padding: 2px 8px; border-radius: 999px; font-size: 11px; margin: 2px; }}
    .chip-alt {{ border-color: #06b6d455; }}
    .muted {{ color: var(--muted); font-size: 13px; }}
    .tiny {{ color: var(--muted); font-size: 11px; margin-bottom: 0; }}
    details summary {{ cursor: pointer; font-size: 12px; font-weight: 600; color: var(--accent); margin-top: 8px; }}
    pre {{ background: #020617; color: #cbd5e1; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    td, th {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
    .disclaimer {{ font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 14px; margin-top: 24px; }}
    .pillar-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 12px; }}
    .pillar-card {{ background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }}
    .pillar-head {{ display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 8px; font-size: 13px; }}
    .pillar-score {{ font-size: 20px; font-weight: 700; margin-bottom: 8px; }}
    .pillar-bar {{ width: 100%; height: 7px; border-radius: 999px; background: var(--border); overflow: hidden; }}
    .pillar-fill {{ height: 100%; border-radius: 999px; }}
    .passed-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }}
    .passed-item {{ display: flex; gap: 10px; align-items: flex-start; background: var(--surface-2); border: 1px solid #10b98144; border-radius: 10px; padding: 10px 12px; }}
    .passed-icon {{ color: #10b981; font-weight: 800; font-size: 15px; line-height: 1.4; }}
    @media print {{ body {{ padding: 0; }} .filter-bar {{ display: none; }} details {{ display: block; }} }}
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <div>
        <div class="sub">SENTINEL — AI-POWERED WEBSITE SECURITY ASSESSMENT REPORT</div>
        <h1>{_e(scan.scope.target_url)}</h1>
        <div class="sub">
          Scan ID: <code>{_e(scan.scan_id)}</code> &nbsp;|&nbsp;
          Engagement: <code>{_e(scan.scope.engagement_id)}</code> &nbsp;|&nbsp;
          Operator: {_e(scan.scope.operator)} &nbsp;|&nbsp;
          Approver: {_e(scan.scope.approver)}
        </div>
      </div>
      <svg width="132" height="132" viewBox="0 0 132 132" aria-label="Security score {score} grade {grade}">
        <circle cx="66" cy="66" r="54" fill="none" stroke="#1e293b" stroke-width="10" />
        <circle cx="66" cy="66" r="54" fill="none" stroke="{score_color}" stroke-width="10"
          stroke-dasharray="{ring_dash}" stroke-dashoffset="{ring_offset}"
          stroke-linecap="round" transform="rotate(-90 66 66)" />
        <text x="66" y="62" text-anchor="middle" fill="#f8fafc" font-size="28" font-weight="700">{_e(grade)}</text>
        <text x="66" y="84" text-anchor="middle" fill="#94a3b8" font-size="13">{score}/100</text>
      </svg>
    </section>

    <section class="kpis">
      <div class="kpi"><div class="label">Unique Issue Types</div><div class="val">{scan.summary.unique_issue_types}</div></div>
      <div class="kpi"><div class="label">Total Instances</div><div class="val">{scan.summary.total_findings}</div></div>
      <div class="kpi"><div class="label">Critical / High</div><div class="val" style="color:#f97316">{sev.get('critical', 0) + sev.get('high', 0)}</div></div>
      <div class="kpi"><div class="label">Medium / Low</div><div class="val" style="color:#eab308">{sev.get('medium', 0)} / {sev.get('low', 0)}</div></div>
      <div class="kpi"><div class="label">Assets Inspected</div><div class="val">{scan.summary.assets_discovered}</div></div>
      <div class="kpi"><div class="label">Out-of-Scope Blocked</div><div class="val" style="color:#06b6d4">{scan.summary.blocked_out_of_scope}</div></div>
      <div class="kpi"><div class="label">AI Evidence Fidelity</div><div class="val" style="color:#10b981">{scan.summary.ai_grounding_rate * 100:.0f}%</div></div>
    </section>

    {pillars_html}
    {passed_html}
    {deep_intel_html}

    <section class="grid-2">
      <div class="panel">
        <h2>Executive Summary</h2>
        <p>{_e(scan.summary.executive_summary)}</p>
        <p class="tiny">AI Triage Provider: <code>{_e(scan.ai_provider)}</code> ({_e(scan.ai_model)}) &bull; Prompt Injections Neutralized: <strong>{scan.summary.prompt_injections_neutralized}</strong></p>
      </div>
      <div class="panel">
        <h2>Compliance Alignment (OWASP 2025 / ISO 27001 / NIST CSF 2.0)</h2>
        <table><thead><tr><th>OWASP Top 10:2025 Category</th><th>Count</th></tr></thead><tbody>{owasp_rows}</tbody></table>
        <div style="margin-top:10px">{iso_tags} {nist_tags}</div>
      </div>
    </section>

    <section class="panel">
      <h2>Normalized Findings &amp; Grounded Triage</h2>
      <div class="filter-bar">
        <button class="filter-btn active" onclick="filterSev('all', this)">All ({scan.summary.total_findings})</button>
        <button class="filter-btn" onclick="filterSev('critical', this)">Critical ({sev.get('critical', 0)})</button>
        <button class="filter-btn" onclick="filterSev('high', this)">High ({sev.get('high', 0)})</button>
        <button class="filter-btn" onclick="filterSev('medium', this)">Medium ({sev.get('medium', 0)})</button>
        <button class="filter-btn" onclick="filterSev('low', this)">Low ({sev.get('low', 0)})</button>
        <button class="filter-btn" onclick="filterSev('info', this)">Info ({sev.get('info', 0)})</button>
      </div>
      {findings_html}
    </section>

    <footer class="disclaimer">
      <strong>Safety &amp; Methodological Disclaimer:</strong> Generated by Sentinel v{_e(scan.tool_version)} under explicit written authorization ({_e(scan.scope.authorization_reference)}).
      Deterministic tools establish observations; AI explains and triages evidence within explicit policy bounds. This assessment does not claim comprehensive security assurance.
    </footer>
  </div>
  <script>
    function filterSev(sev, btn) {{
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.finding-card').forEach(card => {{
        card.style.display = (sev === 'all' || card.dataset.severity === sev) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
