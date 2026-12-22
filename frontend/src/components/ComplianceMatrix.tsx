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
          <Scale className="w-4 h-4 text-cyan-400" aria-hidden="true" />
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
                    count > 0 ? 'rgba(249, 115, 22, 0.38)' : 'rgba(16, 185, 129, 0.30)',
                  background:
                    count > 0 ? 'rgba(249, 115, 22, 0.06)' : 'rgba(16, 185, 129, 0.05)',
                }}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-xs font-bold leading-snug">{cat}</span>
                  {count > 0 ? (
                    <ShieldAlert className="w-4 h-4 text-orange-400 shrink-0" />
                  ) : (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  )}
                </div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-display font-extrabold font-mono">{count}</span>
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
            <p className="text-xs text-emerald-400">All observed passive checks conform cleanly.</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {Object.entries(isoMap)
                .sort((a, b) => b[1] - a[1])
                .map(([ctrl, cnt]) => (
                  <div
                    key={ctrl}
                    className="sentinel-card-elevated px-3 py-2 flex items-center gap-2 text-xs"
                  >
                    <code className="font-bold text-emerald-400">ISO {ctrl}</code>
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 font-mono text-[11px]">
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
            <p className="text-xs text-emerald-400">No NIST CSF 2.0 passive hardening gaps flagged.</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {Object.entries(nistMap)
                .sort((a, b) => b[1] - a[1])
                .map(([ctrl, cnt]) => (
                  <div
                    key={ctrl}
                    className="sentinel-card-elevated px-3 py-2 flex items-center gap-2 text-xs"
                  >
                    <code className="font-bold text-cyan-400">NIST {ctrl}</code>
                    <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 font-mono text-[11px]">
                      {cnt}
                    </span>
                  </div>
                ))}
            </div>
          )}
        </div>
      </div>

      {/* Detailed Control Mapping Table */}
      <div className="sentinel-card p-5">
        <h3 className="text-sm font-bold mb-3">Finding-to-Standard Traceability Matrix</h3>
        <div className="overflow-x-auto">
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
                <tr key={f.finding_id} onClick={() => onInspectFinding(f)} className="cursor-pointer">
                  <td className="font-mono text-xs text-cyan-400 font-semibold">{f.finding_id}</td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="text-xs font-medium">{f.title}</td>
                  <td className="text-xs">{f.compliance.owasp_top10_2025}</td>
                  <td className="font-mono text-xs">{f.compliance.owasp_wstg}</td>
                  <td className="font-mono text-xs">{f.compliance.iso27001_2022.join(', ')}</td>
                  <td className="font-mono text-xs">{f.compliance.nist_csf_2.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
