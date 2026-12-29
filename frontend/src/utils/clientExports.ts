import type { ScanRun, Severity } from '../types'

export type ExportFormat = 'html' | 'json' | 'sarif' | 'md'

export interface ExportResult {
  mode: 'server' | 'client_fallback' | 'error'
  message: string
}

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function escapeMdCell(value: unknown): string {
  return String(value ?? '')
    .replaceAll('|', '\\|')
    .replaceAll('\r', ' ')
    .replaceAll('\n', ' ')
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.style.display = 'none'
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function buildMarkdownReport(scan: ScanRun): string {
  const sev = scan.summary.severity_counts
  const lines: string[] = [
    `# Sentinel Security Assessment Report — ${scan.scan_id}`,
    '',
    `- **Target:** ${scan.scope.target_url}`,
    `- **Engagement:** ${scan.scope.engagement_id}`,
    `- **Operator:** ${scan.scope.operator}`,
    `- **Status:** ${scan.status}`,
    `- **Score / Grade:** ${scan.summary.security_score.toFixed(1)} / 100 (${scan.summary.grade})`,
    `- **Generated:** ${scan.completed_at || scan.created_at}`,
    `- **AI Provider:** ${scan.ai_provider} (${scan.ai_model})`,
    '',
    '## Executive Summary',
    '',
    scan.summary.executive_summary || 'No summary provided.',
    '',
    '## Metrics',
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Total Finding Instances | ${scan.summary.total_findings} |`,
    `| Critical | ${sev.critical || 0} |`,
    `| High | ${sev.high || 0} |`,
    `| Medium | ${sev.medium || 0} |`,
    `| Low | ${sev.low || 0} |`,
    `| Info | ${sev.info || 0} |`,
    `| Assets Discovered | ${scan.summary.assets_discovered} |`,
    `| Requests Sent | ${scan.summary.requests_sent} |`,
    `| Out-of-Scope Blocked | ${scan.summary.blocked_out_of_scope} |`,
    `| Prompt Injections Neutralized | ${scan.summary.prompt_injections_neutralized} |`,
    '',
  ]

  if (scan.summary.passed_controls && scan.summary.passed_controls.length > 0) {
    lines.push('## Verified Protections (Passed Controls)', '')
    for (const c of scan.summary.passed_controls) {
      lines.push(`- **${c.control_id}** (${c.pillar}): ${c.title} — ${c.detail}`)
    }
    lines.push('')
  }

  lines.push('## Findings', '')
  if (scan.findings.length === 0) {
    lines.push('No security findings were recorded for this assessment.')
  } else {
    lines.push('| ID | Severity | Check | Title | Asset | Status | OWASP 2025 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- |')
    for (const f of scan.findings) {
      lines.push(
        `| ${escapeMdCell(f.finding_id)} | ${escapeMdCell(f.severity.toUpperCase())} | ${escapeMdCell(f.check_id)} | ${escapeMdCell(f.title)} | ${escapeMdCell(f.asset)} | ${escapeMdCell(f.status)} | ${escapeMdCell(f.compliance.owasp_top10_2025)} |`,
      )
    }
  }
  lines.push('')

  if (scan.deep_intel && scan.deep_intel.modules_executed?.length > 0) {
    lines.push('## Deep Intelligence Snapshot', '')
    lines.push(`- **Modules Executed:** ${scan.deep_intel.modules_executed.join(', ')}`)
    if (scan.deep_intel.waf_cdn?.length) {
      lines.push(`- **WAF / CDN:** ${scan.deep_intel.waf_cdn.join(', ')}`)
    }
    if (scan.deep_intel.tech_stack?.length) {
      lines.push(
        `- **Technologies:** ${scan.deep_intel.tech_stack.map((t) => (t.version ? `${t.name} ${t.version}` : t.name)).join(', ')}`,
      )
    }
    lines.push('')
  }

  lines.push(
    '---',
    '_Generated as a client-side session snapshot by Sentinel Command Center._',
  )
  return lines.join('\n')
}

export function buildHtmlSummaryReport(scan: ScanRun): string {
  const rows = scan.findings
    .map(
      (f) => `<tr>
        <td><code>${escapeHtml(f.finding_id)}</code></td>
        <td><strong>${escapeHtml(f.severity.toUpperCase())}</strong></td>
        <td><code>${escapeHtml(f.check_id)}</code></td>
        <td>${escapeHtml(f.title)}</td>
        <td><code>${escapeHtml(f.asset)}</code></td>
        <td>${escapeHtml(f.status)}</td>
        <td>${escapeHtml(f.compliance.owasp_top10_2025)}</td>
      </tr>`,
    )
    .join('\n')

  const passedHtml =
    scan.summary.passed_controls && scan.summary.passed_controls.length > 0
      ? `<h2>Verified Protections (${scan.summary.passed_controls.length})</h2>
         <ul>${scan.summary.passed_controls
           .map(
             (c) =>
               `<li><strong>${escapeHtml(c.control_id)}</strong> (${escapeHtml(c.pillar)}): ${escapeHtml(c.title)} — ${escapeHtml(c.detail)}</li>`,
           )
           .join('')}</ul>`
      : ''

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Sentinel Report — ${escapeHtml(scan.scan_id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem; color: #0f172a; background: #f8fafc; line-height: 1.5; }
    .card { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem; }
    h1 { margin: 0 0 .5rem; font-size: 1.5rem; }
    h2 { font-size: 1.125rem; margin: 0 0 .75rem; }
    .meta { color: #475569; font-size: .875rem; }
    .score { font-size: 1.75rem; font-weight: 800; color: #0369a1; }
    table { width: 100%; border-collapse: collapse; font-size: .825rem; }
    th, td { border-bottom: 1px solid #e2e8f0; padding: .5rem .6rem; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-size: .75rem; text-transform: uppercase; letter-spacing: .04em; color: #334155; }
    code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: .8em; }
    .note { font-size: .75rem; color: #64748b; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Sentinel Security Assessment — ${escapeHtml(scan.scan_id)}</h1>
    <div class="meta">Target: <code>${escapeHtml(scan.scope.target_url)}</code> · Engagement: <code>${escapeHtml(scan.scope.engagement_id)}</code> · Operator: ${escapeHtml(scan.scope.operator)}</div>
    <p class="score">${escapeHtml(scan.summary.security_score.toFixed(1))} / 100 (Grade ${escapeHtml(scan.summary.grade)})</p>
    <p>${escapeHtml(scan.summary.executive_summary)}</p>
    <p class="note">Note: Exported from local browser session cache (server export snapshot unavailable on this serverless instance).</p>
  </div>
  ${passedHtml ? `<div class="card">${passedHtml}</div>` : ''}
  <div class="card" style="overflow-x:auto">
    <h2>Findings (${scan.findings.length})</h2>
    <table>
      <thead><tr><th>ID</th><th>Severity</th><th>Check</th><th>Title</th><th>Asset</th><th>Status</th><th>OWASP 2025</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="7">No findings recorded.</td></tr>'}</tbody>
    </table>
  </div>
</body>
</html>`
}

function severityToSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error'
  if (sev === 'medium') return 'warning'
  return 'note'
}

function buildSarifSnapshot(scan: ScanRun): string {
  const seenRules = new Set<string>()
  const rules: Array<Record<string, unknown>> = []
  for (const f of scan.findings) {
    if (seenRules.has(f.check_id)) continue
    seenRules.add(f.check_id)
    rules.push({
      id: f.check_id,
      shortDescription: { text: f.title },
      help: { text: f.recommendation },
      properties: {
        owasp: f.compliance.owasp_top10_2025,
        cwe: f.compliance.cwe_id,
      },
    })
  }
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sentinel Security Agent',
            version: scan.tool_version || '1.0.0',
            rules,
          },
        },
        results: scan.findings.map((f) => ({
          ruleId: f.check_id,
          level: severityToSarifLevel(f.severity),
          message: { text: `${f.title} (${f.asset})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.asset },
              },
            },
          ],
          fingerprints: { sentinelFingerprint: f.fingerprint },
        })),
      },
    ],
  }
  return JSON.stringify(sarif, null, 2)
}

export async function exportScanReport(
  scan: ScanRun,
  format: ExportFormat,
): Promise<ExportResult> {
  const safeId = scan.scan_id.replace(/[^a-zA-Z0-9._-]/g, '_')
  const extMap: Record<ExportFormat, { ext: string; mime: string }> = {
    html: { ext: 'html', mime: 'text/html;charset=utf-8' },
    json: { ext: 'json', mime: 'application/json;charset=utf-8' },
    sarif: { ext: 'sarif.json', mime: 'application/sarif+json;charset=utf-8' },
    md: { ext: 'md', mime: 'text/markdown;charset=utf-8' },
  }
  const meta = extMap[format]
  const filename = `${safeId}.${meta.ext}`
  const url = `/api/scans/${encodeURIComponent(scan.scan_id)}/export/${format}`

  try {
    const res = await fetch(url)
    if (res.ok) {
      const blob = await res.blob()
      if (format === 'html') {
        const htmlBlob = blob.type.includes('html') ? blob : new Blob([blob], { type: meta.mime })
        const objUrl = URL.createObjectURL(htmlBlob)
        const opened = window.open(objUrl, '_blank', 'noopener,noreferrer')
        if (!opened) {
          triggerBlobDownload(htmlBlob, filename)
        }
        setTimeout(() => URL.revokeObjectURL(objUrl), 60_000)
        return { mode: 'server', message: `Opened ${format.toUpperCase()} report for ${scan.scan_id}.` }
      }
      triggerBlobDownload(blob, filename)
      return { mode: 'server', message: `Downloaded ${filename}.` }
    }

    if (res.status !== 404) {
      let detail = `Server export failed (HTTP ${res.status})`
      try {
        const errBody = await res.json()
        if (errBody?.detail) detail = String(errBody.detail)
      } catch {
        // ignore non-JSON body
      }
      return { mode: 'error', message: detail }
    }
  } catch {
    // fall through to local snapshot on network error
  }

  // Graceful client-side fallback when serverless instance does not hold the scan in ephemeral storage
  try {
    let content = ''
    if (format === 'json') {
      content = JSON.stringify(scan, null, 2)
    } else if (format === 'md') {
      content = buildMarkdownReport(scan)
    } else if (format === 'html') {
      content = buildHtmlSummaryReport(scan)
    } else {
      content = buildSarifSnapshot(scan)
    }

    const blob = new Blob([content], { type: meta.mime })
    if (format === 'html') {
      const objUrl = URL.createObjectURL(blob)
      const opened = window.open(objUrl, '_blank', 'noopener,noreferrer')
      if (!opened) {
        triggerBlobDownload(blob, filename)
      }
      setTimeout(() => URL.revokeObjectURL(objUrl), 60_000)
    } else {
      triggerBlobDownload(blob, filename)
    }

    return {
      mode: 'client_fallback',
      message: `Server copy unavailable (ephemeral storage) — exported local ${format.toUpperCase()} snapshot for ${scan.scan_id}.`,
    }
  } catch (err) {
    return {
      mode: 'error',
      message: err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()} report.`,
    }
  }
}
