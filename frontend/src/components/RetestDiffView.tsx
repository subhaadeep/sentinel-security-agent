import { ArrowRight, CheckCircle2, FlaskConical, GitCompareArrows, PlusCircle, TrendingUp } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import type { ScanDiff, ScanListItem } from '../types'

interface RetestDiffViewProps {
  scans: ScanListItem[]
  onRunRemediatedDemo: () => Promise<void>
  isScanning: boolean
}

const DIFF_BADGE: Record<string, { bg: string; color: string; label: string }> = {
  resolved: { bg: 'rgba(16, 185, 129, 0.16)', color: '#10b981', label: 'RESOLVED' },
  improved: { bg: 'rgba(34, 211, 238, 0.16)', color: '#22d3ee', label: 'IMPROVED' },
  persistent: { bg: 'rgba(148, 163, 184, 0.16)', color: '#94a3b8', label: 'PERSISTENT' },
  new: { bg: 'rgba(249, 115, 22, 0.16)', color: '#fb923c', label: 'NEW' },
  regressed: { bg: 'rgba(244, 63, 94, 0.18)', color: '#fb7185', label: 'REGRESSED' },
}

export function RetestDiffView({ scans, onRunRemediatedDemo, isScanning }: RetestDiffViewProps) {
  const [baselineId, setBaselineId] = useState(scans[1]?.scan_id || scans[0]?.scan_id || '')
  const [retestId, setRetestId] = useState(scans[0]?.scan_id || '')
  const [diff, setDiff] = useState<ScanDiff | null>(null)
  const [loading, setLoading] = useState(false)
  const [statusFilter, setStatusFilter] = useState<string>('all')

  useEffect(() => {
    if (scans.length >= 2 && (!baselineId || !retestId || baselineId === retestId)) {
      const vuln = scans.find((s) => s.engagement_id.includes('VULNERABLE'))
      const rem = scans.find((s) => s.engagement_id.includes('REMEDIATED'))
      setBaselineId(vuln?.scan_id || scans[1].scan_id)
      setRetestId(rem?.scan_id || scans[0].scan_id)
    }
  }, [scans])

  useEffect(() => {
    if (!baselineId || !retestId || baselineId === retestId) return
    setLoading(true)
    api
      .compareScans(baselineId, retestId)
      .then(setDiff)
      .catch(() => setDiff(null))
      .finally(() => setLoading(false))
  }, [baselineId, retestId])

  const visibleItems = (diff?.items || []).filter(
    (item) => statusFilter === 'all' || item.status === statusFilter,
  )

  return (
    <div className="space-y-6">
      <div className="sentinel-card p-5 space-y-4">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-bold flex items-center gap-2">
              <GitCompareArrows className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              Retest Comparison &amp; Fix Verification Engine
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Compare any two assessments by deterministic fingerprint to prove fixes resolved issues without regressions.
            </p>
          </div>
          <button
            type="button"
            disabled={isScanning}
            onClick={onRunRemediatedDemo}
            className="px-3.5 py-2 rounded-lg text-xs font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/35 hover:bg-emerald-500/25 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
            Run Remediated Lab Retest
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-[1fr_auto_1fr] gap-3 items-end">
          <div>
            <label htmlFor="diff-baseline" className="block text-xs font-semibold mb-1">
              Baseline Scan (Before Fix)
            </label>
            <select
              id="diff-baseline"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="sentinel-input font-mono !text-xs truncate"
            >
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {s.scan_id} · Grade {s.grade} ({s.security_score}/100)
                </option>
              ))}
            </select>
          </div>
          <div className="hidden md:flex items-center justify-center pb-2.5 text-cyan-400">
            <ArrowRight className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <label htmlFor="diff-retest" className="block text-xs font-semibold mb-1">
              Retest Scan (After Fix)
            </label>
            <select
              id="diff-retest"
              value={retestId}
              onChange={(e) => setRetestId(e.target.value)}
              className="sentinel-input font-mono !text-xs truncate"
            >
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {s.scan_id} · Grade {s.grade} ({s.security_score}/100)
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {loading && (
        <div className="sentinel-card p-8 text-center text-sm text-[var(--text-secondary)]">
          Computing deterministic fingerprint delta...
        </div>
      )}

      {diff && !loading && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Score Delta
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1 flex items-center gap-1.5"
                style={{ color: diff.score_delta >= 0 ? '#10b981' : '#f43f5e' }}
              >
                <TrendingUp className="w-5 h-5" aria-hidden="true" />
                {diff.score_delta >= 0 ? `+${diff.score_delta}` : diff.score_delta}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)]">
                {diff.baseline_score} → {diff.retest_score}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Resolved
              </div>
              <div className="text-2xl font-display font-extrabold font-mono text-emerald-400 mt-1">
                {diff.resolved_count}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Persistent
              </div>
              <div className="text-2xl font-display font-extrabold font-mono text-slate-400 mt-1">
                {diff.persistent_count}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                New Findings
              </div>
              <div className="text-2xl font-display font-extrabold font-mono text-amber-400 mt-1">
                {diff.new_count}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Regressed
              </div>
              <div className="text-2xl font-display font-extrabold font-mono text-rose-400 mt-1">
                {diff.regressed_count}
              </div>
            </div>
          </div>

          <div className="sentinel-card p-5 space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <h3 className="text-sm font-bold">Finding Lifecycle Transitions ({visibleItems.length})</h3>
              <div className="flex gap-1.5 flex-wrap">
                {['all', 'resolved', 'persistent', 'new', 'regressed'].map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setStatusFilter(st)}
                    className="px-2.5 py-1 rounded-full text-xs font-semibold capitalize border cursor-pointer"
                    style={{
                      background:
                        statusFilter === st ? 'var(--accent-cyan)' : 'var(--bg-surface-elevated)',
                      color: statusFilter === st ? '#041520' : 'var(--text-secondary)',
                      borderColor: statusFilter === st ? 'var(--accent-cyan)' : 'var(--border-subtle)',
                    }}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              {visibleItems.map((item) => {
                const badge = DIFF_BADGE[item.status] || DIFF_BADGE.persistent
                return (
                  <div
                    key={item.fingerprint + item.status}
                    className="sentinel-card-elevated p-3.5 flex items-center justify-between gap-4 flex-wrap"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full"
                          style={{ background: badge.bg, color: badge.color }}
                        >
                          {badge.label}
                        </span>
                        <code className="text-xs text-cyan-400">{item.check_id}</code>
                        <span className="text-xs font-semibold">{item.title}</span>
                      </div>
                      <div className="text-[11px] font-mono text-[var(--text-secondary)] mt-1 truncate">
                        {item.asset}
                      </div>
                    </div>
                    <div className="text-xs font-mono text-[var(--text-secondary)] shrink-0">
                      {item.baseline_severity || '—'} → {item.retest_severity || 'FIXED'}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </>
      )}

      {!diff && !loading && scans.length < 2 && (
        <div className="sentinel-card p-8 text-center space-y-3">
          <CheckCircle2 className="w-8 h-8 text-cyan-400 mx-auto" />
          <p className="text-sm font-semibold">Run two scans to unlock Retest Comparison</p>
          <p className="text-xs text-[var(--text-secondary)] max-w-md mx-auto">
            Click "Demo Lab" in the top bar for a Vulnerable baseline scan, then click "Run Remediated Lab Retest" above to watch findings transition to Resolved!
          </p>
        </div>
      )}
    </div>
  )
}
