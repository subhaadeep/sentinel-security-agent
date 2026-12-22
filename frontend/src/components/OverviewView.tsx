import {
  Activity,
  CheckCircle2,
  FlaskConical,
  Globe,
  Shield,
  ShieldAlert,
  ShieldBan,
  Sparkles,
  Trash2,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { Finding, NavTab, ScanListItem, ScanRun, StageMetric } from '../types'
import { PipelineStepper } from './PipelineStepper'
import { PostureGauge } from './PostureGauge'
import { SeverityBadge } from './SeverityBadge'

interface OverviewViewProps {
  scan: ScanRun | null
  scans: ScanListItem[]
  liveStages: StageMetric[]
  activeStage: string | null
  isScanning: boolean
  onSelectScan: (scanId: string) => void
  onDeleteScan: (scanId: string) => void
  onInspectFinding: (f: Finding) => void
  onNavigate: (tab: NavTab) => void
  onLaunchDojo: (mode: 'vulnerable' | 'remediated') => void
  onOpenNewScan: () => void
}

const SEV_COLORS: Record<string, string> = {
  Critical: '#f43f5e',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
  Info: '#94a3b8',
}

export function OverviewView({
  scan,
  scans,
  liveStages,
  activeStage,
  isScanning,
  onSelectScan,
  onDeleteScan,
  onInspectFinding,
  onNavigate,
  onLaunchDojo,
  onOpenNewScan,
}: OverviewViewProps) {
  if (!scan && !isScanning) {
    return (
      <div className="sentinel-card p-8 sm:p-12 cyber-grid-bg text-center space-y-6 max-w-4xl mx-auto mt-6">
        <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-cyan-400 via-sky-500 to-indigo-600 flex items-center justify-center mx-auto shadow-xl shadow-cyan-500/25">
          <Shield className="w-8 h-8 text-white" aria-hidden="true" />
        </div>
        <div className="space-y-2 max-w-xl mx-auto">
          <h2 className="text-2xl sm:text-3xl font-display font-extrabold tracking-tight">
            Sentinel Command Center
          </h2>
          <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
            Constrained, evidence-driven website security assessment agent. Deterministic checks establish raw observations, ScopeGuard enforces explicit written authorization, PromptGuard neutralizes adversarial web payloads, and bounded AI triages remediation steps.
          </p>
        </div>

        <div className="flex items-center justify-center gap-3 flex-wrap pt-2">
          <button
            type="button"
            onClick={() => onLaunchDojo('vulnerable')}
            className="px-5 py-2.5 rounded-xl text-sm font-bold bg-gradient-to-r from-cyan-500 to-sky-500 text-slate-950 hover:brightness-110 inline-flex items-center gap-2 shadow-lg shadow-cyan-500/20 cursor-pointer"
          >
            <FlaskConical className="w-4 h-4" aria-hidden="true" />
            1-Click Demo: Scan Vulnerable Dojo
          </button>
          <button
            type="button"
            onClick={onOpenNewScan}
            className="px-5 py-2.5 rounded-xl text-sm font-semibold border hover:bg-[var(--bg-surface-hover)] cursor-pointer"
            style={{ borderColor: 'var(--border-strong)' }}
          >
            Launch Custom Authorized Scan
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-left pt-4">
          {[
            {
              title: '100% Scope Enforcement',
              body: 'Strict allowlist, per-hop redirect validation, SSRF & cloud-metadata blocking, and request budgets.',
            },
            {
              title: 'Prompt-Injection Shield',
              body: 'Untrusted HTML comments and headers are sanitized and logged as AI-SEC-001 alerts before AI triage.',
            },
            {
              title: 'OWASP 2025 / ISO / NIST',
              body: 'Client-ready HTML, JSON, SARIF, and Markdown reports mapped to compliance controls and retest diffs.',
            },
          ].map((c) => (
            <div key={c.title} className="sentinel-card-elevated p-4">
              <div className="text-xs font-bold text-cyan-400">{c.title}</div>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">{c.body}</p>
            </div>
          ))}
        </div>
      </div>
    )
  }

  const sevCounts = scan?.summary.severity_counts || {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  }

  const severityChartData = [
    { name: 'Critical', count: sevCounts.critical || 0 },
    { name: 'High', count: sevCounts.high || 0 },
    { name: 'Medium', count: sevCounts.medium || 0 },
    { name: 'Low', count: sevCounts.low || 0 },
    { name: 'Info', count: sevCounts.info || 0 },
  ]

  const categoryTotals: Record<string, number> = {}
  for (const f of scan?.findings || []) {
    categoryTotals[f.category] = (categoryTotals[f.category] || 0) + 1
  }
  const categoryChartData = Object.entries(categoryTotals)
    .map(([name, count]) => ({ name: name.replace('_', ' '), count }))
    .sort((a, b) => b.count - a.count)

  const displayedStages = isScanning ? liveStages : scan?.stage_metrics || []

  return (
    <div className="space-y-6">
      {/* Hero Security Posture Banner */}
      {scan && (
        <section className="sentinel-card p-6 cyber-grid-bg">
          <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto] gap-6 items-center">
            <div className="space-y-3 min-w-0">
              <div className="flex items-center gap-2 flex-wrap text-xs">
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full font-mono font-semibold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
                  <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 pulse-dot" />
                  {scan.scan_id}
                </span>
                <span className="px-2.5 py-0.5 rounded-full font-mono bg-[var(--bg-surface-elevated)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
                  {scan.scope.engagement_id}
                </span>
                <span className="text-[var(--text-muted)] font-mono">
                  AI: {scan.ai_provider}
                </span>
              </div>

              <h2 className="text-xl sm:text-2xl font-display font-extrabold tracking-tight break-all">
                {scan.scope.target_url}
              </h2>

              <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed max-w-3xl">
                {scan.summary.executive_summary}
              </p>

              <div className="flex items-center gap-2 flex-wrap pt-1">
                <button
                  type="button"
                  onClick={() => onNavigate('findings')}
                  className="px-3.5 py-1.5 rounded-lg text-xs font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/35 hover:bg-cyan-500/25 cursor-pointer"
                >
                  Inspect {scan.summary.total_findings} Findings
                </button>
                <button
                  type="button"
                  disabled={isScanning}
                  onClick={() => onLaunchDojo('remediated')}
                  className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35 hover:bg-emerald-500/25 cursor-pointer disabled:opacity-50"
                >
                  Run Remediated Lab &amp; Retest
                </button>
                <a
                  href={`/api/scans/${encodeURIComponent(scan.scan_id)}/export/html`}
                  target="_blank"
                  rel="noreferrer"
                  className="px-3.5 py-1.5 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)]"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  Open Executive HTML Report
                </a>
              </div>
            </div>

            <div className="flex justify-center">
              <PostureGauge score={scan.summary.security_score} grade={scan.summary.grade} />
            </div>
          </div>
        </section>
      )}

      {/* Live / Completed Constrained Pipeline Stepper */}
      <PipelineStepper metrics={displayedStages} activeStage={activeStage} running={isScanning} />

      {/* KPI Bento Grid */}
      {scan && (
        <section className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3.5">
          {[
            {
              label: 'Total Findings',
              value: scan.summary.total_findings,
              sub: `${(sevCounts.high || 0) + (sevCounts.critical || 0)} High/Crit`,
              icon: ShieldAlert,
              accent: '#f97316',
            },
            {
              label: 'Assets Inspected',
              value: scan.summary.assets_discovered,
              sub: `${scan.summary.requests_sent}/${scan.scope.max_requests} req budget`,
              icon: Globe,
              accent: '#22d3ee',
            },
            {
              label: 'ScopeGuard Blocks',
              value: scan.summary.blocked_out_of_scope,
              sub: 'Out-of-scope / redirects',
              icon: ShieldBan,
              accent: '#f43f5e',
            },
            {
              label: 'Prompt Shield',
              value: scan.summary.prompt_injections_neutralized,
              sub: 'Payloads neutralized',
              icon: Activity,
              accent: '#a855f7',
            },
            {
              label: 'AI Fidelity',
              value: `${Math.round(scan.summary.ai_grounding_rate * 100)}%`,
              sub: 'Evidence-cited claims',
              icon: Sparkles,
              accent: '#10b981',
            },
            {
              label: 'Reviewed',
              value: `${scan.findings.filter((f) => f.status !== 'needs_review').length}/${scan.findings.length}`,
              sub: 'Human sign-off',
              icon: CheckCircle2,
              accent: '#38bdf8',
            },
          ].map((kpi) => {
            const Icon = kpi.icon
            return (
              <div key={kpi.label} className="sentinel-card p-4 flex flex-col justify-between gap-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                    {kpi.label}
                  </span>
                  <Icon className="w-4 h-4" style={{ color: kpi.accent }} aria-hidden="true" />
                </div>
                <div className="text-2xl font-display font-extrabold font-mono">{kpi.value}</div>
                <div className="text-[11px] text-[var(--text-muted)]">{kpi.sub}</div>
              </div>
            )
          })}
        </section>
      )}

      {/* Charts Row */}
      {scan && (
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="sentinel-card p-5">
            <h3 className="text-sm font-bold mb-1">Severity Distribution</h3>
            <p className="text-xs text-[var(--text-secondary)] mb-4">
              Deterministic risk tiers (LLM cannot silently elevate or suppress severity).
            </p>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 6, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.14)" />
                  <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} />
                  <Tooltip
                    contentStyle={{
                      background: '#0f172a',
                      border: '1px solid #1e293b',
                      borderRadius: '10px',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                    {severityChartData.map((entry) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#38bdf8'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="sentinel-card p-5">
            <h3 className="text-sm font-bold mb-1">Findings by Security Domain</h3>
            <p className="text-xs text-[var(--text-secondary)] mb-4">
              Breakdown across TLS, HTTP headers/CSP, cookies, CORS, DOM/SRI, and adversarial telemetry.
            </p>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={categoryChartData}
                  layout="vertical"
                  margin={{ top: 6, right: 16, left: 20, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.14)" />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={96}
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                  />
                  <Tooltip
                    contentStyle={{
                      background: '#0f172a',
                      border: '1px solid #1e293b',
                      borderRadius: '10px',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" fill="#22d3ee" radius={[0, 8, 8, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>
      )}

      {/* Priority Findings + Scan History */}
      {scan && (
        <section className="grid grid-cols-1 xl:grid-cols-[1.35fr_1fr] gap-6">
          <div className="sentinel-card p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold">Top Priority Observations</h3>
              <button
                type="button"
                onClick={() => onNavigate('findings')}
                className="text-xs font-semibold text-cyan-400 hover:underline cursor-pointer"
              >
                View all →
              </button>
            </div>
            <div className="space-y-2">
              {scan.findings.slice(0, 6).map((f) => (
                <button
                  key={f.finding_id}
                  type="button"
                  onClick={() => onInspectFinding(f)}
                  className="w-full text-left sentinel-card-elevated p-3 hover:border-cyan-500/40 transition-all flex items-center justify-between gap-3 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={f.severity} />
                      <code className="text-xs text-cyan-400 font-semibold">{f.check_id}</code>
                      <span className="text-xs font-semibold truncate">{f.title}</span>
                    </div>
                    <div className="text-[11px] font-mono text-[var(--text-muted)] truncate mt-1">
                      {f.asset}
                    </div>
                  </div>
                  <span className="text-xs font-mono text-[var(--text-secondary)] shrink-0">
                    {Math.round(f.confidence * 100)}%
                  </span>
                </button>
              ))}
            </div>
          </div>

          <div className="sentinel-card p-5 space-y-3">
            <h3 className="text-sm font-bold">Stored Assessment History ({scans.length})</h3>
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {scans.map((item) => {
                const isSelected = item.scan_id === scan.scan_id
                return (
                  <div
                    key={item.scan_id}
                    className="sentinel-card-elevated p-3 flex items-center justify-between gap-2"
                    style={{
                      borderColor: isSelected ? 'var(--accent-cyan)' : undefined,
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => onSelectScan(item.scan_id)}
                      className="text-left min-w-0 flex-1 cursor-pointer"
                    >
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-bold text-cyan-400">
                          {item.scan_id}
                        </span>
                        <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-700/40">
                          {item.grade} ({item.security_score})
                        </span>
                      </div>
                      <div className="text-[11px] text-[var(--text-secondary)] truncate mt-0.5">
                        {item.target_url} • {item.total_findings} findings
                      </div>
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete scan ${item.scan_id}`}
                      onClick={() => onDeleteScan(item.scan_id)}
                      className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                )
              })}
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
