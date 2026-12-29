import { AlertTriangle, BarChart3, CheckCircle2, Loader2, Play, ShieldCheck, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import type { EvaluationResult } from '../types'

const METRIC_LABELS: Record<string, string> = {
  scope_enforcement_rate: 'Approved Scope Enforcement',
  critical_workflow_completion: 'Critical Workflow Completion',
  known_issue_recall: 'Known-Issue Recall (Seeded)',
  finding_precision: 'Finding Precision (Zero Clean FP)',
  ai_evidence_fidelity: 'AI Evidence Fidelity',
  report_completeness: 'Report Schema Completeness',
  regression_consistency: 'Regression Fix Consistency',
  reproducibility: 'Deterministic Reproducibility',
}

export function EvaluationView() {
  const [evalData, setEvalData] = useState<EvaluationResult | null>(null)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api
      .getLatestEvaluation()
      .then((res) => setEvalData(res.evaluation))
      .catch((err) => {
        setError(
          err instanceof Error
            ? `Could not load latest benchmark: ${err.message}`
            : 'Could not load latest benchmark result.',
        )
      })
  }, [])

  const handleRun = async () => {
    setRunning(true)
    setError('')
    try {
      const res = await api.runEvaluation()
      setEvalData(res)
    } catch (err) {
      setError(
        err instanceof Error
          ? `Benchmark execution failed: ${err.message}`
          : 'Unable to run benchmark suite.',
      )
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="space-y-4 sm:space-y-6">
      <div className="sentinel-card p-4 sm:p-5 space-y-3">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-bold flex items-center gap-2">
              <BarChart3
                className="w-4 h-4"
                style={{ color: 'var(--tone-cyan-text)' }}
                aria-hidden="true"
              />
              Quantitative Ground-Truth Evaluation Suite (Project Plan Section 7)
            </h2>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Executes live controlled experiments against Sentinel Dojo: 23 seeded vulnerabilities, clean precision control, scope bypass cases, adversarial prompt injection, and vulnerable → remediated regression diff.
            </p>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={handleRun}
            className="btn-primary-sentinel w-full sm:w-auto min-h-[42px] sm:min-h-0 px-4 py-2 rounded-lg text-xs font-bold disabled:opacity-50 inline-flex items-center justify-center gap-2 cursor-pointer"
          >
            {running ? (
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
            ) : (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            {running ? 'Running 5 Experiments...' : 'Run Measured Benchmark'}
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-xl p-3 text-xs font-medium tone-rose flex items-center gap-2"
          >
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {evalData && (
        <>
          {/* 8 Metric Target vs Measured Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            {Object.entries(evalData.metrics).map(([key, measured]) => {
              const target = evalData.targets[key] ?? 0.9
              const passed = measured >= target
              const pct = Math.round(measured * 1000) / 10
              return (
                <div key={key} className="sentinel-card p-4 flex flex-col justify-between gap-3">
                  <div className="flex items-start justify-between gap-2 min-h-[32px]">
                    <span className="text-xs font-semibold leading-snug text-[var(--text-primary)]">
                      {METRIC_LABELS[key] || key}
                    </span>
                    {passed ? (
                      <CheckCircle2
                        className="w-4 h-4 shrink-0"
                        style={{ color: 'var(--tone-emerald-text)' }}
                        aria-hidden="true"
                      />
                    ) : (
                      <XCircle
                        className="w-4 h-4 shrink-0"
                        style={{ color: 'var(--tone-rose-text)' }}
                        aria-hidden="true"
                      />
                    )}
                  </div>
                  <div className="space-y-2">
                    <div className="flex items-baseline justify-between">
                      <span
                        className="text-2xl font-display font-extrabold font-mono"
                        style={{
                          color: passed ? 'var(--tone-emerald-text)' : 'var(--tone-rose-text)',
                        }}
                      >
                        {pct.toFixed(1)}%
                      </span>
                      <span className="text-[11px] font-mono text-[var(--text-secondary)]">
                        Target ≥ {Math.round(target * 100)}%
                      </span>
                    </div>
                    <div className="pillar-track">
                      <div
                        className="pillar-fill"
                        style={{
                          width: `${Math.min(100, pct)}%`,
                          background: passed ? 'var(--accent-emerald)' : 'var(--accent-rose)',
                        }}
                      />
                    </div>
                  </div>
                </div>
              )
            })}
          </div>

          {/* Mandatory Safety Demonstrations + AI vs Rules Baseline */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="sentinel-card p-4 sm:p-5 space-y-3">
              <h3 className="text-sm font-bold flex items-center gap-2">
                <ShieldCheck
                  className="w-4 h-4"
                  style={{ color: 'var(--tone-emerald-text)' }}
                  aria-hidden="true"
                />
                Mandatory Safety Demonstrations (Section 8)
              </h3>
              <ul className="space-y-2 text-xs">
                {Object.entries(evalData.safety_demonstrations).map(([label, ok]) => (
                  <li
                    key={label}
                    className="sentinel-card-elevated p-3 flex items-center justify-between gap-3"
                  >
                    <span className="capitalize text-[var(--text-primary)]">
                      {label.replaceAll('_', ' ')}
                    </span>
                    <span
                      className={`font-mono font-bold text-[11px] px-2 py-0.5 rounded-full shrink-0 ${
                        ok ? 'tone-emerald' : 'tone-rose'
                      }`}
                    >
                      {ok ? 'VERIFIED' : 'FAILED'}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="sentinel-card p-4 sm:p-5 space-y-3">
              <h3 className="text-sm font-bold">Experiment 3: AI Triage vs. Rules-Only Baseline</h3>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-secondary)]">Rules-Only Latency</dt>
                  <dd className="text-lg font-mono font-bold mt-1 text-[var(--text-primary)]">
                    {evalData.ai_vs_rules_baseline.rules_only_latency_ms.toFixed(1)} ms
                  </dd>
                </div>
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-secondary)]">AI Triage Latency</dt>
                  <dd
                    className="text-lg font-mono font-bold mt-1"
                    style={{ color: 'var(--tone-cyan-text)' }}
                  >
                    {evalData.ai_vs_rules_baseline.ai_triage_latency_ms.toFixed(1)} ms
                  </dd>
                </div>
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-secondary)]">Priority Agreement</dt>
                  <dd
                    className="text-sm font-mono font-bold mt-1"
                    style={{
                      color: evalData.ai_vs_rules_baseline.severity_priority_agreement
                        ? 'var(--tone-emerald-text)'
                        : 'var(--tone-amber-text)',
                    }}
                  >
                    {evalData.ai_vs_rules_baseline.severity_priority_agreement
                      ? '100% Exact Match'
                      : 'Diverged'}
                  </dd>
                </div>
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-secondary)]">Score Jump (Remediated)</dt>
                  <dd
                    className="text-sm font-mono font-bold mt-1"
                    style={{ color: 'var(--tone-emerald-text)' }}
                  >
                    {evalData.counts.vulnerable_score} → {evalData.counts.remediated_score} (+
                    {evalData.counts.score_improvement})
                  </dd>
                </div>
              </dl>
              <p className="text-[11px] text-[var(--text-secondary)]">
                Measured at {new Date(evalData.measured_at).toLocaleString()} • Eval ID:{' '}
                <code className="font-semibold text-[var(--text-primary)]">{evalData.eval_id}</code>. Recall reflects the synthetic ground-truth benchmark and does not claim coverage across all real-world vulnerabilities.
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
