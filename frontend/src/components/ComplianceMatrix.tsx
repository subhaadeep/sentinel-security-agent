import { CheckCircle2, Scale, ShieldAlert } from 'lucide-react'
import type { Finding, ScanRun } from '../types'
import { SeverityBadge } from './SeverityBadge'

const OWASP_2025_CATEGORIES = [
  'A01:2025 Broken Access Control',
  'A02:2025 Security Misconfiguration',
  'A04:2025 Cryptographic Failures',
  'A05:2025 Injection',
  'A07:2025 Authentication Failures',
  'A08:2025 Software or Data Integrity Failures',
  'A09:2025 Security Logging and Alerting Failures',
]

export function ComplianceMatrix({
  scan,
  onInspectFinding,
}: {
  scan: ScanRun
  onInspectFinding: (f: Finding) => void
}) {
  const owaspMap = scan.summary.compliance_frameworks.owasp_top10_2025 || {}
  const isoMap = scan.summary.compliance_frameworks.iso27001_2022 || {}
  const nistMap = scan.summary.compliance_frameworks.nist_csf_2 || {}

  return (
    <div className="space-y-6">
      <div className="sentinel-card p-5">
        <div className="flex items-center gap-2 mb-1">
          <Scale
            className="w-4 h-4"
            style={{ color: 'var(--tone-cyan-text)' }}
            aria-hidden="true"
          />
          <h2 className="text-base font-bold">
            Multi-Framework Compliance Alignment
          </h2>
        </div>
        <p className="text-xs text-[var(--text-secondary)]">
          Every deterministic Sentinel observation maps directly to OWASP Top 10:2025, OWASP WSTG v4.2, ISO/IEC 27001:2022 Annex A, and NIST CSF 2.0 controls for client-ready VAPT deliverables.
        </p>

        {/* OWASP Top 10:2025 Heatmap */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 mt-5">
          {OWASP_2025_CATEGORIES.map((cat) => {
            const count = owaspMap[cat] || 0
            return (
              <div
                key={cat}
                className="rounded-xl p-4 border flex flex-col justify-between gap-3"
                style={{
                  borderColor:
                    count > 0 ? 'var(--tone-orange-border)' : 'var(--tone-emerald-border)',
                  background:
                    count > 0 ? 'var(--tone-orange-bg)' : 'var(--tone-emerald-bg)',
                }}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-xs font-bold leading-snug text-[var(--text-primary)]">
                    {cat}
                  </span>
                  {count > 0 ? (
                    <ShieldAlert
                      className="w-4 h-4 shrink-0"
                      style={{ color: 'var(--tone-orange-text)' }}
                      aria-hidden="true"
                    />
                  ) : (
                    <CheckCircle2
                      className="w-4 h-4 shrink-0"
                      style={{ color: 'var(--tone-emerald-text)' }}
                      aria-hidden="true"
                    />
                  )}
                </div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-display font-extrabold font-mono text-[var(--text-primary)]">
                    {count}
                  </span>
                  <span className="text-[11px] text-[var(--text-secondary)]">
                    {count > 0 ? 'finding(s) mapped' : 'no passive gaps'}
                  </span>
                </div>
              </div>
            )
          })}
        </div>
      </div>

      {/* ISO 27001:2022 & NIST CSF 2.0 Control Clusters */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="sentinel-card p-5">
          <h3 className="text-sm font-bold mb-3">ISO/IEC 27001:2022 Annex A Controls Impacted</h3>
          {Object.keys(isoMap).length === 0 ? (
            <p className="text-xs font-medium" style={{ color: 'var(--tone-emerald-text)' }}>
              All observed passive checks conform cleanly.
            </p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {Object.entries(isoMap)
                .sort((a, b) => b[1] - a[1])
                .map(([ctrl, cnt]) => (
                  <div
                    key={ctrl}
                    className="sentinel-card-elevated px-3 py-2 flex items-center gap-2 text-xs"
                  >
                    <code
                      className="font-bold"
                      style={{ color: 'var(--tone-emerald-text)' }}
                    >
                      ISO {ctrl}
                    </code>
                    <span className="px-1.5 py-0.5 rounded tone-emerald font-mono text-[11px] font-semibold">
                      {cnt}
                    </span>
                  </div>
                ))}
            </div>
          )}
        </div>

        <div className="sentinel-card p-5">
          <h3 className="text-sm font-bold mb-3">NIST CSF 2.0 Subcategories Impacted</h3>
          {Object.keys(nistMap).length === 0 ? (
            <p className="text-xs font-medium" style={{ color: 'var(--tone-emerald-text)' }}>
              No NIST CSF 2.0 passive hardening gaps flagged.
            </p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {Object.entries(nistMap)
                .sort((a, b) => b[1] - a[1])
                .map(([ctrl, cnt]) => (
                  <div
                    key={ctrl}
                    className="sentinel-card-elevated px-3 py-2 flex items-center gap-2 text-xs"
                  >
                    <code
                      className="font-bold"
                      style={{ color: 'var(--tone-cyan-text)' }}
                    >
                      NIST {ctrl}
                    </code>
                    <span className="px-1.5 py-0.5 rounded tone-cyan font-mono text-[11px] font-semibold">
                      {cnt}
                    </span>
                  </div>
                ))}
            </div>
          )}
        </div>
      </div>

      {/* Detailed Control Mapping Table */}
      <div className="sentinel-card p-4 sm:p-5">
        <h3 className="text-sm font-bold mb-3">Finding-to-Standard Traceability Matrix</h3>

        {/* Mobile Card View */}
        <div className="md:hidden space-y-2.5">
          {scan.findings.map((f) => (
            <button
              key={f.finding_id}
              type="button"
              onClick={() => onInspectFinding(f)}
              className="w-full text-left sentinel-card-elevated p-3.5 space-y-2 cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <code
                    className="font-mono text-xs font-semibold"
                    style={{ color: 'var(--tone-cyan-text)' }}
                  >
                    {f.finding_id}
                  </code>
                  <SeverityBadge severity={f.severity} />
                </div>
                <span className="font-mono text-[10.5px] text-[var(--text-muted)]">
                  {f.compliance.cwe_id}
                </span>
              </div>
              <div className="text-xs font-semibold text-[var(--text-primary)] leading-snug">
                {f.title}
              </div>
              <div className="flex flex-wrap gap-1.5 text-[10.5px]">
                <span className="px-2 py-0.5 rounded tone-indigo font-medium">
                  {f.compliance.owasp_top10_2025}
                </span>
                <span className="px-2 py-0.5 rounded tone-slate font-mono">
                  {f.compliance.owasp_wstg}
                </span>
                {f.compliance.iso27001_2022.map((iso) => (
                  <span key={iso} className="px-2 py-0.5 rounded tone-emerald font-mono">
                    ISO {iso}
                  </span>
                ))}
                {f.compliance.nist_csf_2.map((n) => (
                  <span key={n} className="px-2 py-0.5 rounded tone-cyan font-mono">
                    NIST {n}
                  </span>
                ))}
              </div>
            </button>
          ))}
        </div>

        {/* Desktop Matrix Table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="sentinel-table">
            <caption className="visually-hidden">Compliance traceability table</caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Severity</th>
                <th scope="col">Observation</th>
                <th scope="col">OWASP Top 10:2025</th>
                <th scope="col">WSTG v4.2</th>
                <th scope="col">ISO 27001</th>
                <th scope="col">NIST CSF 2.0</th>
              </tr>
            </thead>
            <tbody>
              {scan.findings.map((f) => (
                <tr
                  key={f.finding_id}
                  tabIndex={0}
                  onClick={() => onInspectFinding(f)}
                  onKeyDown={(e) => {
                    if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault()
                      onInspectFinding(f)
                    }
                  }}
                  aria-label={`Inspect finding ${f.finding_id}: ${f.title}`}
                  className="cursor-pointer"
                >
                  <td
                    className="font-mono text-xs font-semibold"
                    style={{ color: 'var(--tone-cyan-text)' }}
                  >
                    {f.finding_id}
                  </td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="text-xs font-medium text-[var(--text-primary)]">{f.title}</td>
                  <td className="text-xs text-[var(--text-primary)]">{f.compliance.owasp_top10_2025}</td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">{f.compliance.owasp_wstg}</td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">{f.compliance.iso27001_2022.join(', ')}</td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">{f.compliance.nist_csf_2.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
