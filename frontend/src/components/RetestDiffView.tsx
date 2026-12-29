import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  GitCompareArrows,
  TrendingUp,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import type { ScanDiff, ScanListItem } from '../types'

interface RetestDiffViewProps {
  scans: ScanListItem[]
  onRunRemediatedDemo: () => Promise<void>
  isScanning: boolean
}

const DIFF_BADGE: Record<string, { tone: string; label: string }> = {
  resolved: { tone: 'tone-emerald', label: 'RESOLVED' },
  improved: { tone: 'tone-cyan', label: 'IMPROVED' },
  persistent: { tone: 'tone-slate', label: 'PERSISTENT' },
  new: { tone: 'tone-orange', label: 'NEW' },
  regressed: { tone: 'tone-rose', label: 'REGRESSED' },
}

export function RetestDiffView({ scans, onRunRemediatedDemo, isScanning }: RetestDiffViewProps) {
  const [baselineId, setBaselineId] = useState(scans[1]?.scan_id || scans[0]?.scan_id || '')
  const [retestId, setRetestId] = useState(scans[0]?.scan_id || '')
  const [diff, setDiff] = useState<ScanDiff | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [statusFilter, setStatusFilter] = useState<string>('all')

  // Keep selections valid when scans are added or deleted
  useEffect(() => {
    const validIds = new Set(scans.map((s) => s.scan_id))
    const baseMissing = !baselineId || !validIds.has(baselineId)
    const retestMissing = !retestId || !validIds.has(retestId)

    if (scans.length === 0) {
      setBaselineId('')
      setRetestId('')
      setDiff(null)
      setError('')
      return
    }

    if (scans.length === 1) {
      setBaselineId(scans[0].scan_id)
      setRetestId(scans[0].scan_id)
      setDiff(null)
      setError('')
      return
    }

    if (baseMissing || retestMissing || baselineId === retestId) {
      const vuln = scans.find((s) => s.engagement_id.includes('VULNERABLE'))
      const rem = scans.find((s) => s.engagement_id.includes('REMEDIATED'))
      const nextBase = baseMissing
        ? vuln?.scan_id || scans[1].scan_id
        : baselineId
      let nextRetest = retestMissing
        ? rem?.scan_id || scans[0].scan_id
        : retestId

      if (nextBase === nextRetest) {
        const other = scans.find((s) => s.scan_id !== nextBase)
        nextRetest = other ? other.scan_id : nextBase
      }
      setBaselineId(nextBase)
      setRetestId(nextRetest)
    }
  }, [scans, baselineId, retestId])

  useEffect(() => {
    const validIds = new Set(scans.map((s) => s.scan_id))
    if (
      !baselineId ||
      !retestId ||
      baselineId === retestId ||
      !validIds.has(baselineId) ||
      !validIds.has(retestId)
    ) {
      setDiff(null)
      setError('')
      setLoading(false)
      return
    }

    let cancelled = false
    setLoading(true)
    setError('')
    api
      .compareScans(baselineId, retestId)
      .then((res) => {
        if (!cancelled) setDiff(res)
      })
      .catch((err) => {
        if (!cancelled) {
          setDiff(null)
          setError(
            err instanceof Error
              ? `Unable to compare scans: ${err.message}`
              : 'Unable to compute comparison diff between selected scans.',
          )
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [baselineId, retestId, scans])

  const visibleItems = (diff?.items || []).filter(
    (item) => statusFilter === 'all' || item.status === statusFilter,
  )

  const targetMismatch =
    diff !== null &&
    diff.baseline_target.replace(/\/+$/, '').toLowerCase() !==
      diff.retest_target.replace(/\/+$/, '').toLowerCase()

  return (
    <div className="space-y-4 sm:space-y-6">
      <div className="sentinel-card p-4 sm:p-5 space-y-4">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-bold flex items-center gap-2">
              <GitCompareArrows
                className="w-4 h-4"
                style={{ color: 'var(--tone-cyan-text)' }}
                aria-hidden="true"
              />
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
            className="w-full sm:w-auto min-h-[40px] sm:min-h-0 px-3.5 py-2 rounded-lg text-xs font-bold tone-emerald hover:brightness-105 inline-flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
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
          <div
            className="hidden md:flex items-center justify-center pb-2.5"
            style={{ color: 'var(--tone-cyan-text)' }}
          >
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

        {baselineId && retestId && baselineId === retestId && scans.length >= 2 && (
          <div role="status" className="rounded-xl p-3 text-xs tone-slate">
            Select two different assessment runs above to compute a before/after diff.
          </div>
        )}

        {error && (
          <div role="alert" className="rounded-xl p-3 text-xs font-medium tone-rose flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {loading && (
        <div className="sentinel-card p-8 text-center text-sm text-[var(--text-secondary)]">
          Computing deterministic fingerprint delta...
        </div>
      )}

      {diff && !loading && (
        <>
          {targetMismatch && (
            <div
              role="alert"
              className="rounded-xl p-4 tone-amber flex items-start gap-2.5 text-xs"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-0.5 min-w-0">
                <div className="font-bold">Comparing different target websites</div>
                <p className="text-[var(--text-primary)] break-all">
                  Baseline targets <code className="font-semibold">{diff.baseline_target}</code> while retest targets{' '}
                  <code className="font-semibold">{diff.retest_target}</code>. Score delta and resolved/new counts reflect differences between two separate hosts rather than a remediation retest of the same site.
                </p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Score Delta
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1 flex items-center gap-1.5"
                style={{
                  color: diff.score_delta >= 0 ? 'var(--tone-emerald-text)' : 'var(--tone-rose-text)',
                }}
              >
                <TrendingUp className="w-5 h-5" aria-hidden="true" />
                {diff.score_delta >= 0 ? `+${diff.score_delta}` : diff.score_delta}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-secondary)]">
                {diff.baseline_score} → {diff.retest_score}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Resolved
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1"
                style={{ color: 'var(--tone-emerald-text)' }}
              >
                {diff.resolved_count}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Improved
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1"
                style={{ color: 'var(--tone-cyan-text)' }}
              >
                {diff.improved_count ?? 0}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Persistent
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1"
                style={{ color: 'var(--tone-slate-text)' }}
              >
                {diff.persistent_count}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                New Findings
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1"
                style={{ color: 'var(--tone-orange-text)' }}
              >
                {diff.new_count}
              </div>
            </div>
            <div className="sentinel-card p-4">
              <div className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                Regressed
              </div>
              <div
                className="text-2xl font-display font-extrabold font-mono mt-1"
                style={{ color: 'var(--tone-rose-text)' }}
              >
                {diff.regressed_count}
              </div>
            </div>
          </div>

          <div className="sentinel-card p-4 sm:p-5 space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <h3 className="text-sm font-bold">Finding Lifecycle Transitions ({visibleItems.length})</h3>
              <div className="flex gap-1.5 flex-wrap">
                {['all', 'resolved', 'improved', 'persistent', 'new', 'regressed'].map((st) => (
                  <button
                    key={st}
                    type="button"
                    aria-pressed={statusFilter === st}
                    onClick={() => setStatusFilter(st)}
                    className={`px-2.5 py-1 rounded-full text-xs font-semibold capitalize border cursor-pointer transition-colors ${
                      statusFilter === st
                        ? 'tone-cyan'
                        : 'text-[var(--text-secondary)] bg-[var(--bg-surface-elevated)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              {visibleItems.length === 0 ? (
                <div className="sentinel-card-elevated p-5 text-center text-xs text-[var(--text-secondary)]">
                  No transitions match the selected filter ({statusFilter}).
                </div>
              ) : (
                visibleItems.map((item) => {
                  const badge = DIFF_BADGE[item.status] || DIFF_BADGE.persistent
                  return (
                    <div
                      key={item.fingerprint + item.status}
                      className="sentinel-card-elevated p-3.5 flex items-center justify-between gap-4 flex-wrap"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span
                            className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${badge.tone}`}
                          >
                            {badge.label}
                          </span>
                          <code
                            className="text-xs font-semibold"
                            style={{ color: 'var(--tone-cyan-text)' }}
                          >
                            {item.check_id}
                          </code>
                          <span className="text-xs font-semibold text-[var(--text-primary)]">
                            {item.title}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-[var(--text-secondary)] mt-1 break-all">
                          {item.asset}
                        </div>
                      </div>
                      <div className="text-xs font-mono text-[var(--text-secondary)] shrink-0">
                        {item.baseline_severity || '—'} → {item.retest_severity || 'FIXED'}
                      </div>
                    </div>
                  )
                })
              )}
            </div>
          </div>
        </>
      )}

      {!diff && !loading && scans.length < 2 && (
        <div className="sentinel-card p-8 text-center space-y-3">
          <CheckCircle2
            className="w-8 h-8 mx-auto"
            style={{ color: 'var(--tone-cyan-text)' }}
            aria-hidden="true"
          />
          <p className="text-sm font-semibold">Run two scans to unlock Retest Comparison</p>
          <p className="text-xs text-[var(--text-secondary)] max-w-md mx-auto">
            Click &quot;Demo Lab&quot; in the top bar for a Vulnerable baseline scan, then click &quot;Run Remediated Lab Retest&quot; above to watch findings transition to Resolved!
          </p>
        </div>
      )}
    </div>
  )
}
