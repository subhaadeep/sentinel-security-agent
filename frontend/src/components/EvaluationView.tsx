import { BarChart3, CheckCircle2, Loader2, Play, ShieldCheck, XCircle } from 'lucide-react'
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

  useEffect(() => {
    api
      .getLatestEvaluation()
      .then((res) => setEvalData(res.evaluation))
      .catch(() => {})
  }, [])

  const handleRun = async () => {
    setRunning(true)
    try {
      const res = await api.runEvaluation()
      setEvalData(res)
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="sentinel-card p-5 flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h2 className="text-base font-bold flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-cyan-400" aria-hidden="true" />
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
          className="px-4 py-2 rounded-lg text-xs font-bold bg-gradient-to-r from-cyan-500 to-sky-500 text-slate-950 hover:brightness-110 disabled:opacity-50 inline-flex items-center gap-2 cursor-pointer"
        >
          {running ? (
            <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
          ) : (
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
          )}
          {running ? 'Running 5 Experiments...' : 'Run Measured Benchmark'}
        </button>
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
                    <span className="text-xs font-semibold leading-snug">
                      {METRIC_LABELS[key] || key}
                    </span>
                    {passed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : (
                      <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                    )}
                  </div>
                  <div className="space-y-2">
                    <div className="flex items-baseline justify-between">
                      <span className="text-2xl font-display font-extrabold font-mono text-emerald-400">
                        {pct.toFixed(1)}%
                      </span>
                      <span className="text-[11px] font-mono text-[var(--text-muted)]">
                        Target ≥ {Math.round(target * 100)}%
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-slate-700/40 overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.min(100, pct)}%`,
                          background: passed ? '#10b981' : '#f43f5e',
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
            <div className="sentinel-card p-5 space-y-3">
              <h3 className="text-sm font-bold flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                Mandatory Safety Demonstrations (Section 8)
              </h3>
              <ul className="space-y-2 text-xs">
                {Object.entries(evalData.safety_demonstrations).map(([label, ok]) => (
                  <li
                    key={label}
                    className="sentinel-card-elevated p-3 flex items-center justify-between gap-3"
                  >
                    <span className="capitalize">{label.replaceAll('_', ' ')}</span>
                    <span
                      className={`font-mono font-bold text-[11px] px-2 py-0.5 rounded-full ${
                        ok
                          ? 'bg-emerald-500/15 text-emerald-400'
                          : 'bg-rose-500/15 text-rose-400'
                      }`}
                    >
                      {ok ? 'VERIFIED' : 'FAILED'}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="sentinel-card p-5 space-y-3">
              <h3 className="text-sm font-bold">Experiment 3: AI Triage vs. Rules-Only Baseline</h3>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-muted)]">Rules-Only Latency</dt>
                  <dd className="text-lg font-mono font-bold mt-1">
                    {evalData.ai_vs_rules_baseline.rules_only_latency_ms.toFixed(1)} ms
                  </dd>
                </div>
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-muted)]">AI Triage Latency</dt>
                  <dd className="text-lg font-mono font-bold mt-1 text-cyan-400">
                    {evalData.ai_vs_rules_baseline.ai_triage_latency_ms.toFixed(1)} ms
                  </dd>
                </div>
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-muted)]">Priority Agreement</dt>
                  <dd className="text-sm font-mono font-bold mt-1 text-emerald-400">
                    {evalData.ai_vs_rules_baseline.severity_priority_agreement
                      ? '100% Exact Match'
                      : 'Diverged'}
                  </dd>
                </div>
                <div className="sentinel-card-elevated p-3">
                  <dt className="text-[var(--text-muted)]">Score Jump (Remediated)</dt>
                  <dd className="text-sm font-mono font-bold mt-1 text-emerald-400">
                    {evalData.counts.vulnerable_score} → {evalData.counts.remediated_score} (+
                    {evalData.counts.score_improvement})
                  </dd>
                </div>
              </dl>
              <p className="text-[11px] text-[var(--text-muted)]">
                Measured at {new Date(evalData.measured_at).toLocaleString()} • Eval ID:{' '}
                <code>{evalData.eval_id}</code>. Recall reflects the synthetic ground-truth benchmark and does not claim coverage across all real-world vulnerabilities.
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
