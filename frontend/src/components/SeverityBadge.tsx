import type { ReviewStatus, Severity } from '../types'

const SEV_CLASSES: Record<Severity, { cls: string; dot: string }> = {
  critical: { cls: 'tone-rose', dot: 'var(--tone-rose-text)' },
  high: { cls: 'tone-orange', dot: 'var(--tone-orange-text)' },
  medium: { cls: 'tone-amber', dot: 'var(--tone-amber-text)' },
  low: { cls: 'tone-cyan', dot: 'var(--tone-cyan-text)' },
  info: { cls: 'tone-slate', dot: 'var(--tone-slate-text)' },
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEV_CLASSES[severity] || SEV_CLASSES.info
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider whitespace-nowrap ${s.cls}`}
    >
      <span
        className="w-1.5 h-1.5 rounded-full shrink-0"
        style={{ background: s.dot }}
        aria-hidden="true"
      />
      {severity}
    </span>
  )
}

const STATUS_LABELS: Record<ReviewStatus, { label: string; cls: string }> = {
  needs_review: { label: 'Needs Review', cls: 'tone-amber' },
  confirmed: { label: 'Confirmed', cls: 'tone-rose' },
  false_positive: { label: 'False Positive', cls: 'tone-slate' },
  accepted_risk: { label: 'Accepted Risk', cls: 'tone-indigo' },
  remediated: { label: 'Remediated', cls: 'tone-emerald' },
}

export function StatusPill({ status }: { status: ReviewStatus }) {
  const cfg = STATUS_LABELS[status] || STATUS_LABELS.needs_review
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap ${cfg.cls}`}
    >
      {cfg.label}
    </span>
  )
}
