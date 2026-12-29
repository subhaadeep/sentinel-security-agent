import { CheckCircle2, Circle, Loader2, ShieldAlert, SkipForward } from 'lucide-react'
import type { StageMetric } from '../types'

const ORDERED_STAGES = [
  { id: 'initialize', label: 'Initialize' },
  { id: 'scope_guard', label: 'Scope Guard' },
  { id: 'discover', label: 'Discover' },
  { id: 'inspect', label: 'Deterministic' },
  { id: 'prompt_sanitize', label: 'Prompt Shield' },
  { id: 'normalize', label: 'Normalize' },
  { id: 'ai_triage', label: 'AI Triage' },
  { id: 'validate', label: 'Verify Claims' },
  { id: 'report', label: 'Report' },
]

interface PipelineStepperProps {
  metrics: StageMetric[]
  activeStage?: string | null
  running?: boolean
}

export function PipelineStepper({ metrics, activeStage, running }: PipelineStepperProps) {
  const byId = new Map(metrics.map((m) => [m.stage, m]))

  return (
    <div className="sentinel-card p-3.5 sm:p-5">
      <div className="flex items-center justify-between gap-3 mb-4 flex-wrap">
        <div>
          <h3 className="text-sm font-bold tracking-tight">
            Constrained State-Machine Pipeline Telemetry
          </h3>
          <p className="text-xs text-[var(--text-secondary)]">
            Every stage has strict inputs, policy gates, and observable duration metrics.
          </p>
        </div>
        {running ? (
          <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold tone-cyan">
            <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            Live Stream Active
          </span>
        ) : (
          <span className="text-xs font-mono text-[var(--text-secondary)]">
            Total pipeline:{' '}
            {metrics.reduce((acc, m) => acc + (m.duration_ms || 0), 0).toFixed(0)} ms
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 lg:grid-cols-9 gap-2 sm:gap-2.5">
        {ORDERED_STAGES.map((st, idx) => {
          const metric = byId.get(st.id)
          const isCurrent = running && activeStage === st.id
          const isDone = metric?.status === 'completed'
          const isSkipped = metric?.status === 'skipped'
          const isFailed = metric?.status === 'failed'

          return (
            <div
              key={st.id}
              title={metric?.summary || st.label}
              className="rounded-xl p-2.5 border transition-all flex flex-col justify-between min-h-[76px]"
              style={{
                borderColor: isCurrent
                  ? 'var(--tone-cyan-border)'
                  : isDone
                    ? 'var(--tone-emerald-border)'
                    : isFailed
                      ? 'var(--tone-rose-border)'
                      : 'var(--border-subtle)',
                background: isCurrent
                  ? 'var(--tone-cyan-bg)'
                  : isDone
                    ? 'var(--tone-emerald-bg)'
                    : isFailed
                      ? 'var(--tone-rose-bg)'
                      : 'var(--bg-surface-elevated)',
              }}
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono text-[var(--text-secondary)]">0{idx + 1}</span>
                {isCurrent ? (
                  <Loader2
                    className="w-3.5 h-3.5 animate-spin"
                    style={{ color: 'var(--tone-cyan-text)' }}
                    aria-hidden="true"
                  />
                ) : isDone ? (
                  <CheckCircle2
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--tone-emerald-text)' }}
                    aria-hidden="true"
                  />
                ) : isSkipped ? (
                  <SkipForward
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--tone-slate-text)' }}
                    aria-hidden="true"
                  />
                ) : isFailed ? (
                  <ShieldAlert
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--tone-rose-text)' }}
                    aria-hidden="true"
                  />
                ) : (
                  <Circle
                    className="w-3.5 h-3.5 opacity-40"
                    style={{ color: 'var(--text-secondary)' }}
                    aria-hidden="true"
                  />
                )}
              </div>
              <div>
                <div className="text-xs font-semibold leading-tight mt-1 text-[var(--text-primary)]">
                  {st.label}
                </div>
                <div className="text-[10px] font-mono text-[var(--text-secondary)] mt-0.5">
                  {metric ? `${metric.duration_ms.toFixed(0)}ms` : isCurrent ? 'running' : 'idle'}
                </div>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
