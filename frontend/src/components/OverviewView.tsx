import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cookie,
  ExternalLink,
  Globe,
  Layers,
  Lock,
  Radar,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { useEffect, useState } from 'react'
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
import type {
  Finding,
  NavTab,
  PillarScore,
  ScanListItem,
  ScanModuleMeta,
  ScanRun,
  ScopeConfig,
  Severity,
  StageMetric,
} from '../types'
import type { ExportFormat } from '../utils/clientExports'
import { PipelineStepper } from './PipelineStepper'
import { PostureGauge } from './PostureGauge'
import { QuickScanBar } from './QuickScanBar'
import { SeverityBadge } from './SeverityBadge'

interface OverviewViewProps {
  scan: ScanRun | null
  scans: ScanListItem[]
  liveStages: StageMetric[]
  activeStage: string | null
  isScanning: boolean
  isRescoring?: boolean
  availableModules?: ScanModuleMeta[]
  onSelectScan: (scanId: string) => void
  onDeleteScan: (scanId: string) => void
  onRescoreScan?: (scanId: string) => void
  onExport?: (format: ExportFormat) => void
  onInspectFinding: (f: Finding) => void
  onNavigate: (tab: NavTab) => void
  onLaunchDojo: (mode: 'vulnerable' | 'remediated', deepScan?: boolean) => void
  onLaunchScan: (scope: Partial<ScopeConfig>) => Promise<void>
  onOpenNewScan: () => void
}

const SEV_COLORS: Record<string, string> = {
  Critical: '#f43f5e',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#0ea5e9',
  Info: '#94a3b8',
}

const SEV_WEIGHT: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
}

const PILLAR_META: Record<
  PillarScore['status'],
  { label: string; pillClass: string; barColor: string }
> = {
  strong: {
    label: 'Strong',
    pillClass: 'tone-emerald',
    barColor: '#10b981',
  },
  good: {
    label: 'Good',
    pillClass: 'tone-cyan',
    barColor: '#0ea5e9',
  },
  needs_attention: {
    label: 'Needs Attention',
    pillClass: 'tone-amber',
    barColor: '#f59e0b',
  },
  critical: {
    label: 'Critical',
    pillClass: 'tone-rose',
    barColor: '#f43f5e',
  },
}

function getPillarIcon(id: string) {
  switch (id) {
    case 'transport':
    case 'transport_tls':
    case 'tls':
      return Lock
    case 'headers':
    case 'defense_headers':
      return ShieldCheck
    case 'cookies':
    case 'cookies_sessions':
      return Cookie
    case 'app':
    case 'app_cors_content':
    case 'content':
      return Layers
    case 'dns':
    case 'trust_dns':
      return Radio
    default:
      return Shield
  }
}

export function OverviewView({
  scan,
  scans,
  liveStages,
  activeStage,
  isScanning,
  isRescoring = false,
  availableModules,
  onSelectScan,
  onDeleteScan,
  onRescoreScan,
  onExport,
  onInspectFinding,
  onNavigate,
  onLaunchDojo,
  onLaunchScan,
  onOpenNewScan,
}: OverviewViewProps) {
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)

  useEffect(() => {
    if (!confirmDeleteId) return
    const timer = window.setTimeout(() => setConfirmDeleteId(null), 5000)
    return () => window.clearTimeout(timer)
  }, [confirmDeleteId])

  if (!scan && !isScanning) {
    return (
      <div className="space-y-6 max-w-5xl mx-auto mt-2 animate-panel-in">
        <div className="text-center space-y-2 pt-2">
          <div className="w-12 h-12 rounded-2xl bg-gradient-to-br from-sky-500 via-cyan-500 to-indigo-600 flex items-center justify-center mx-auto shadow-lg shadow-sky-500/20">
            <Shield className="w-6 h-6 text-white" aria-hidden="true" />
          </div>
          <h2 className="text-2xl sm:text-3xl font-display font-extrabold tracking-tight">
            Sentinel Security Command Center
          </h2>
          <p className="text-sm text-[var(--text-secondary)] max-w-2xl mx-auto leading-relaxed">
            Evidence-driven passive website assessment. Deterministic checks establish raw facts, ScopeGuard enforces authorization, PromptGuard blocks adversarial payloads, and bounded AI accelerates remediation.
          </p>
        </div>

        <QuickScanBar
          availableModules={availableModules}
          onLaunch={onLaunchScan}
          onLaunchDojo={onLaunchDojo}
          isScanning={isScanning}
        />

        <div className="flex justify-center">
          <button
            type="button"
            onClick={onOpenNewScan}
            className="text-xs font-semibold text-[var(--text-secondary)] hover:text-[var(--text-primary)] underline underline-offset-4 cursor-pointer"
          >
            Prefer the full scope wizard modal? Open Launch Modal →
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5 text-left">
          {[
            {
              title: '100% Scope Enforcement',
              body: 'Strict allowlist, per-hop redirect validation, SSRF & metadata blocking, and conservative request budgets.',
              tone: 'tone-cyan',
            },
            {
              title: 'Calibrated 5-Pillar Scoring',
              body: 'Deduplicated rubric credits verified TLS, HSTS, SPF/DMARC, and headers instead of multiplying noise across pages.',
              tone: 'tone-emerald',
            },
            {
              title: 'OWASP 2025 / ISO / NIST',
              body: 'Audit-ready HTML, JSON, SARIF, and Markdown reports mapped to compliance controls and before/after retest diffs.',
              tone: 'tone-indigo',
            },
          ].map((c) => (
            <div key={c.title} className="sentinel-card p-4 space-y-1.5">
              <span className={`inline-block text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full ${c.tone}`}>
                {c.title}
              </span>
              <p className="text-xs text-[var(--text-secondary)] leading-relaxed">{c.body}</p>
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

  const uniqueIssueTypes = scan
    ? (scan.summary.unique_issue_types ??
      new Set(scan.findings.map((f) => `${f.check_id}::${f.severity}`)).size)
    : 0

  const actionableCount =
    (sevCounts.critical || 0) +
    (sevCounts.high || 0) +
    (sevCounts.medium || 0) +
    (sevCounts.low || 0)

  const pillarScores = scan?.summary.pillar_scores || []
  const passedControls = scan?.summary.passed_controls || []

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

  // Group top priority observations by check_id+severity so the overview highlights distinct risks first
  const priorityGroups = (() => {
    if (!scan) return []
    const map = new Map<string, { rep: Finding; count: number }>()
    for (const f of scan.findings) {
      const key = `${f.check_id}::${f.severity}`
      const existing = map.get(key)
      if (!existing) {
        map.set(key, { rep: f, count: 1 })
      } else {
        existing.count += 1
        if (f.confidence > existing.rep.confidence) {
          existing.rep = f
        }
      }
    }
    return [...map.values()]
      .sort((a, b) => {
        const wDiff = SEV_WEIGHT[b.rep.severity] - SEV_WEIGHT[a.rep.severity]
        if (wDiff !== 0) return wDiff
        return b.count - a.count
      })
      .slice(0, 6)
  })()

  const displayedStages = isScanning ? liveStages : scan?.stage_metrics || []

  return (
    <div className="space-y-4 sm:space-y-5 animate-panel-in">
      {/* Hero Quick-Scan Bar (Always accessible at the top) */}
      <QuickScanBar
        compact
        availableModules={availableModules}
        currentTargetUrl={scan?.scope.target_url}
        onLaunch={onLaunchScan}
        onLaunchDojo={onLaunchDojo}
        isScanning={isScanning}
      />

      {/* Error / Blocked Scan Message Banner */}
      {scan && scan.error_message && (
        <div
          role="alert"
          className="rounded-xl p-4 tone-rose flex items-start gap-2.5 text-xs"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-0.5 min-w-0">
            <div className="font-bold">
              Scan {scan.status === 'blocked' ? 'Blocked by Policy' : 'Encountered an Error'}
            </div>
            <p className="text-[var(--text-primary)] break-words">{scan.error_message}</p>
          </div>
        </div>
      )}

      {/* Crisp Hero Security Posture Banner (sized cleanly above the fold at 1440x900) */}
      {scan && (
        <section className="sentinel-card p-4 sm:p-5 cyber-grid-bg">
          <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto] gap-5 items-center">
            <div className="space-y-2.5 min-w-0">
              <div className="flex items-center gap-2 flex-wrap text-[11px]">
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full font-mono font-semibold tone-cyan">
                  <span
                    className="w-1.5 h-1.5 rounded-full pulse-dot"
                    style={{ background: 'var(--accent-cyan)' }}
                    aria-hidden="true"
                  />
                  {scan.scan_id}
                </span>
                <span className="px-2.5 py-0.5 rounded-full font-mono tone-slate">
                  {scan.scope.engagement_id}
                </span>
                <span className="text-[var(--text-muted)] font-mono">
                  AI: {scan.ai_provider}
                </span>
                {passedControls.length > 0 && (
                  <span className="px-2.5 py-0.5 rounded-full font-semibold tone-emerald">
                    {passedControls.length} control{passedControls.length === 1 ? '' : 's'} verified
                  </span>
                )}
              </div>

              <h2 className="text-lg sm:text-2xl font-display font-extrabold tracking-tight break-all leading-tight">
                {scan.scope.target_url}
              </h2>

              <p className="text-xs sm:text-[13px] text-[var(--text-secondary)] leading-relaxed max-w-3xl">
                {scan.summary.executive_summary}
              </p>

              <div className="flex items-center gap-2 flex-wrap pt-1">
                <button
                  type="button"
                  onClick={() => onNavigate('findings')}
                  className="btn-primary-sentinel w-full sm:w-auto min-h-[40px] sm:min-h-0 px-3.5 py-1.5 rounded-lg text-xs font-bold cursor-pointer inline-flex items-center justify-center"
                >
                  Review {uniqueIssueTypes} Unique Checks ({actionableCount} actionable)
                </button>
                <button
                  type="button"
                  disabled={isScanning}
                  onClick={() => onLaunchDojo('remediated')}
                  className="px-3.5 py-1.5 rounded-lg text-xs font-semibold tone-emerald hover:brightness-105 cursor-pointer disabled:opacity-50"
                >
                  Run Remediated Lab &amp; Retest
                </button>
                {onExport ? (
                  <button
                    type="button"
                    onClick={() => onExport('html')}
                    className="px-3.5 py-1.5 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)] inline-flex items-center gap-1.5 cursor-pointer"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    Executive HTML Report
                    <ExternalLink className="w-3 h-3 opacity-70" aria-hidden="true" />
                  </button>
                ) : (
                  <a
                    href={`/api/scans/${encodeURIComponent(scan.scan_id)}/export/html`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3.5 py-1.5 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)] inline-flex items-center gap-1.5"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    Executive HTML Report
                    <ExternalLink className="w-3 h-3 opacity-70" aria-hidden="true" />
                  </a>
                )}
              </div>
            </div>

            <div className="flex justify-center shrink-0">
              <PostureGauge score={scan.summary.security_score} grade={scan.summary.grade} />
            </div>
          </div>
        </section>
      )}

      {/* KPI Bento Grid — Unique Checks clearly separated from total page instances */}
      {scan && (
        <section
          aria-label="Key Security Metrics"
          className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3"
        >
          {[
            {
              label: 'Unique Checks',
              value: uniqueIssueTypes,
              sub: `${scan.summary.total_findings} total page instances`,
              icon: ShieldAlert,
              accent: 'var(--tone-orange-text)',
            },
            {
              label: 'Assets Inspected',
              value: scan.summary.assets_discovered,
              sub: `${scan.summary.requests_sent}/${scan.scope.max_requests} req budget`,
              icon: Globe,
              accent: 'var(--tone-cyan-text)',
            },
            {
              label: 'ScopeGuard Blocks',
              value: scan.summary.blocked_out_of_scope,
              sub: 'Out-of-scope / redirects',
              icon: ShieldBan,
              accent: 'var(--tone-rose-text)',
            },
            {
              label: 'Prompt Shield',
              value: scan.summary.prompt_injections_neutralized,
              sub: 'Payloads neutralized',
              icon: Activity,
              accent: 'var(--tone-indigo-text)',
            },
            {
              label: 'AI Fidelity',
              value: `${Math.round(scan.summary.ai_grounding_rate * 100)}%`,
              sub: 'Evidence-cited claims',
              icon: Sparkles,
              accent: 'var(--tone-emerald-text)',
            },
            {
              label: 'Reviewed',
              value: `${scan.findings.filter((f) => f.status !== 'needs_review').length}/${scan.findings.length}`,
              sub: 'Human sign-off',
              icon: CheckCircle2,
              accent: 'var(--accent-cyan)',
            },
          ].map((kpi) => {
            const Icon = kpi.icon
            return (
              <div key={kpi.label} className="sentinel-card p-3.5 flex flex-col justify-between gap-1.5">
                <div className="flex items-center justify-between gap-1">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                    {kpi.label}
                  </span>
                  <Icon className="w-4 h-4 shrink-0" style={{ color: kpi.accent }} aria-hidden="true" />
                </div>
                <div className="text-2xl font-display font-extrabold font-mono leading-tight">
                  {kpi.value}
                </div>
                <div className="text-[11px] text-[var(--text-muted)] truncate">{kpi.sub}</div>
              </div>
            )
          })}
        </section>
      )}

      {/* 5-Pillar Security Scorecard */}
      {scan && pillarScores.length > 0 && (
        <section aria-labelledby="pillar-scorecard-heading" className="sentinel-card p-4 sm:p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div>
              <h3 id="pillar-scorecard-heading" className="text-sm font-bold flex items-center gap-2">
                <ShieldCheck className="w-4 h-4" style={{ color: 'var(--accent-cyan)' }} aria-hidden="true" />
                5-Pillar Security Scorecard
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                Calibrated deduplicated scoring — each check deducts once per domain instead of multiplying across pages.
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {onRescoreScan && (
                <button
                  type="button"
                  disabled={isRescoring || isScanning}
                  onClick={() => onRescoreScan(scan.scan_id)}
                  className="px-2.5 py-1 rounded-full text-[11px] font-semibold border text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                  style={{ borderColor: 'var(--border-subtle)' }}
                  title="Recompute this scan's score using the active calibrated rubric"
                >
                  <RefreshCw
                    className={`w-3 h-3 ${isRescoring ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  {isRescoring ? 'Recalculating…' : 'Recalculate Score'}
                </button>
              )}
              <span className="text-xs font-mono font-semibold px-2.5 py-1 rounded-full tone-slate">
                Total: {scan.summary.security_score.toFixed(1)} / 100
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
            {pillarScores.map((pillar) => {
              const meta = PILLAR_META[pillar.status] || PILLAR_META.good
              const pct = Math.max(0, Math.min(100, pillar.percentage))
              const Icon = getPillarIcon(pillar.id)
              return (
                <div
                  key={pillar.id}
                  className="sentinel-card-elevated min-w-0 p-3.5 flex flex-col justify-between gap-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <Icon
                        className="w-4 h-4 shrink-0"
                        style={{ color: meta.barColor }}
                        aria-hidden="true"
                      />
                      <span className="text-xs font-bold leading-tight truncate">
                        {pillar.name}
                      </span>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between flex-wrap gap-x-1.5 gap-y-1">
                      <span className="font-mono text-sm font-extrabold whitespace-nowrap shrink-0">
                        {pillar.score.toFixed(pillar.score % 1 === 0 ? 0 : 1)}
                        <span className="text-xs font-normal text-[var(--text-muted)] whitespace-nowrap">
                          {' '}/ {pillar.max_score}
                        </span>
                      </span>
                      <span
                        className={`text-[9.5px] font-bold uppercase tracking-normal px-1.5 py-0.5 rounded-full whitespace-nowrap shrink-0 ${meta.pillClass}`}
                      >
                        {meta.label}
                      </span>
                    </div>

                    <div
                      className="pillar-track"
                      role="progressbar"
                      aria-valuenow={Math.round(pillar.score * 10) / 10}
                      aria-valuemin={0}
                      aria-valuemax={pillar.max_score}
                      aria-label={`${pillar.name}: ${pillar.score} out of ${pillar.max_score} (${Math.round(pct)}%)`}
                    >
                      <div
                        className="pillar-fill"
                        style={{ width: `${pct}%`, background: meta.barColor }}
                      />
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        </section>
      )}

      {/* Deep Intelligence Compact Summary Strip */}
      {scan && (
        <section
          aria-label="Deep Intelligence Summary"
          className="sentinel-card p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
        >
          <div className="flex items-start sm:items-center gap-3 min-w-0 flex-wrap">
            <div className="w-8 h-8 rounded-lg pill-deep-active flex items-center justify-center shrink-0">
              <Radar className="w-4 h-4" aria-hidden="true" />
            </div>
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--text-primary)]">
                  Deep Intelligence
                </h3>
                <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-indigo">
                  {scan.deep_intel?.modules_executed?.length || 0}/8 engines
                </span>
                {scan.tls_info?.tls_grade && (
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-emerald">
                    TLS {scan.tls_info.tls_grade}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                {(scan.deep_intel?.waf_cdn || []).slice(0, 3).map((edge) => (
                  <span
                    key={edge}
                    className="text-[10.5px] font-semibold px-2 py-0.5 rounded-full tone-emerald"
                  >
                    {edge}
                  </span>
                ))}
                {(scan.deep_intel?.tech_stack || []).slice(0, 5).map((t, i) => (
                  <span
                    key={`${t.name}-${i}`}
                    className="text-[10.5px] font-mono font-semibold px-2 py-0.5 rounded-full tone-slate"
                  >
                    {t.name}
                    {t.version ? ` v${t.version}` : ''}
                  </span>
                ))}
                {(!scan.deep_intel ||
                  ((scan.deep_intel.tech_stack?.length || 0) === 0 &&
                    (scan.deep_intel.waf_cdn?.length || 0) === 0)) && (
                  <span className="text-xs text-[var(--text-secondary)]">
                    Run a Deep Scan above to fingerprint stack, TLS crypto, APIs &amp; JS bundles.
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            {(!scan.deep_intel?.modules_executed?.length ||
              scan.deep_intel.modules_executed.length < 8) && (
              <button
                type="button"
                disabled={isScanning}
                onClick={() => onLaunchDojo('vulnerable', true)}
                className="px-3 py-1.5 rounded-lg text-xs font-semibold pill-deep-idle cursor-pointer disabled:opacity-50"
              >
                Deep Demo
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('deep-intel')}
              className="pill-deep-active px-3.5 py-1.5 rounded-lg text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer hover:brightness-110"
            >
              Open Deep Intelligence →
            </button>
          </div>
        </section>
      )}

      {/* Verified Protections (Passed Controls) */}
      {scan && passedControls.length > 0 && (
        <section aria-labelledby="passed-controls-heading" className="sentinel-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div>
              <h3 id="passed-controls-heading" className="text-sm font-bold flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4" style={{ color: 'var(--tone-emerald-text)' }} aria-hidden="true" />
                Verified Protections (Passed Controls)
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                Security defenses confirmed working during this passive assessment.
              </p>
            </div>
            <span className="text-xs font-bold px-2.5 py-1 rounded-full tone-emerald">
              {passedControls.length} Passed
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {passedControls.map((ctrl) => (
              <div
                key={ctrl.control_id}
                className="rounded-xl p-3 flex items-start gap-2.5 border"
                style={{
                  background: 'var(--tone-emerald-bg)',
                  borderColor: 'var(--tone-emerald-border)',
                }}
              >
                <CheckCircle2
                  className="w-4 h-4 shrink-0 mt-0.5"
                  style={{ color: 'var(--tone-emerald-text)' }}
                  aria-hidden="true"
                />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-[var(--text-primary)] leading-snug">
                      {ctrl.title}
                    </span>
                  </div>
                  <p className="text-[11px] text-[var(--text-secondary)] leading-snug">
                    {ctrl.detail}
                  </p>
                  <div className="flex items-center gap-1.5 pt-0.5">
                    <code className="text-[10px] font-mono font-semibold" style={{ color: 'var(--tone-emerald-text)' }}>
                      {ctrl.control_id}
                    </code>
                    <span className="text-[10px] text-[var(--text-secondary)]" aria-hidden="true">•</span>
                    <span className="text-[10px] font-medium text-[var(--text-secondary)]">{ctrl.pillar}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Live / Completed Constrained Pipeline Stepper */}
      <PipelineStepper metrics={displayedStages} activeStage={activeStage} running={isScanning} />

      {/* Charts Row */}
      {scan && (
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="sentinel-card p-4 sm:p-5">
            <h3 className="text-sm font-bold mb-1">Severity Distribution (All Instances)</h3>
            <p className="text-xs text-[var(--text-secondary)] mb-4">
              Deterministic risk tiers (AI cannot silently elevate or suppress severity).
            </p>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 6, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.16)" />
                  <XAxis dataKey="name" tick={{ fill: 'var(--text-secondary)', fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fill: 'var(--text-secondary)', fontSize: 12 }} />
                  <Tooltip
                    contentStyle={{
                      background: 'var(--bg-surface)',
                      border: '1px solid var(--border-strong)',
                      borderRadius: '10px',
                      color: 'var(--text-primary)',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                    {severityChartData.map((entry) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#0ea5e9'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="sentinel-card p-4 sm:p-5">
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
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.16)" />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: 'var(--text-secondary)', fontSize: 12 }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={96}
                    tick={{ fill: 'var(--text-secondary)', fontSize: 11 }}
                  />
                  <Tooltip
                    contentStyle={{
                      background: 'var(--bg-surface)',
                      border: '1px solid var(--border-strong)',
                      borderRadius: '10px',
                      color: 'var(--text-primary)',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" fill="#0ea5e9" radius={[0, 8, 8, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>
      )}

      {/* Priority Unique Findings + Scan History */}
      {scan && (
        <section className="grid grid-cols-1 xl:grid-cols-[1.35fr_1fr] gap-5">
          <div className="sentinel-card p-4 sm:p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold">Top Priority Unique Checks</h3>
                <p className="text-[11px] text-[var(--text-muted)]">
                  Deduplicated by check and severity so key risks surface first.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('findings')}
                className="text-xs font-semibold hover:underline cursor-pointer shrink-0"
                style={{ color: 'var(--tone-cyan-text)' }}
              >
                View all →
              </button>
            </div>
            <div className="space-y-2">
              {priorityGroups.length === 0 ? (
                <div className="sentinel-card-elevated p-5 text-center text-xs text-[var(--text-secondary)]">
                  No findings recorded for this assessment.
                </div>
              ) : (
                priorityGroups.map(({ rep, count }) => (
                  <button
                    key={`${rep.check_id}-${rep.severity}`}
                    type="button"
                    onClick={() => onInspectFinding(rep)}
                    className="w-full text-left sentinel-card-elevated sentinel-card-interactive p-3 flex items-center justify-between gap-3 cursor-pointer"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <SeverityBadge severity={rep.severity} />
                        <code
                          className="text-xs font-semibold"
                          style={{ color: 'var(--tone-cyan-text)' }}
                        >
                          {rep.check_id}
                        </code>
                        <span className="text-xs font-semibold truncate">{rep.title}</span>
                      </div>
                      <div className="text-[11px] font-mono text-[var(--text-muted)] truncate mt-1">
                        {rep.asset}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {count > 1 && (
                        <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full tone-slate">
                          {count} pages
                        </span>
                      )}
                      <span className="text-xs font-mono text-[var(--text-secondary)]">
                        {Math.round(rep.confidence * 100)}%
                      </span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="sentinel-card p-4 sm:p-5 space-y-3">
            <h3 className="text-sm font-bold">Stored Assessment History ({scans.length})</h3>
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {scans.map((item) => {
                const isSelected = item.scan_id === scan.scan_id
                return (
                  <div
                    key={item.scan_id}
                    className="sentinel-card-elevated p-3 flex items-center justify-between gap-2 flex-wrap sm:flex-nowrap"
                    style={{
                      borderColor: isSelected ? 'var(--accent-cyan)' : undefined,
                      background: isSelected ? 'var(--tone-cyan-bg)' : undefined,
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => onSelectScan(item.scan_id)}
                      className="text-left min-w-0 flex-1 cursor-pointer"
                    >
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className="font-mono text-xs font-bold"
                          style={{ color: 'var(--tone-cyan-text)' }}
                        >
                          {item.scan_id}
                        </span>
                        <span className="text-[11px] font-mono px-1.5 py-0.5 rounded tone-slate">
                          {item.grade} ({item.security_score})
                        </span>
                      </div>
                      <div className="text-[11px] text-[var(--text-secondary)] truncate mt-0.5">
                        {item.target_url} • {item.total_findings} instances
                      </div>
                    </button>
                    {confirmDeleteId === item.scan_id ? (
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setConfirmDeleteId(null)
                            onDeleteScan(item.scan_id)
                          }}
                          className="px-2 py-1 rounded-lg text-[10.5px] font-bold tone-rose hover:brightness-95 cursor-pointer whitespace-nowrap"
                          aria-label={`Confirm delete scan ${item.scan_id}`}
                        >
                          Confirm?
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-1.5 py-1 rounded-lg text-[10.5px] font-semibold text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                          aria-label="Cancel delete"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        aria-label={`Delete scan ${item.scan_id}`}
                        onClick={() => setConfirmDeleteId(item.scan_id)}
                        className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--tone-rose-text)] hover:bg-[var(--tone-rose-bg)] cursor-pointer transition-colors shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    )}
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
