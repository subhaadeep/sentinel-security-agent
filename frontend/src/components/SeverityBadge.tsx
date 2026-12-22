import type { ReviewStatus, Severity } from '../types'

const SEV_STYLES: Record<Severity, { bg: string; text: string; border: string; dot: string }> = {
  critical: {
    bg: 'rgba(244, 63, 94, 0.14)',
    text: '#fb7185',
    border: 'rgba(244, 63, 94, 0.42)',
    dot: '#f43f5e',
  },
  high: {
    bg: 'rgba(249, 115, 22, 0.14)',
    text: '#fb923c',
    border: 'rgba(249, 115, 22, 0.42)',
    dot: '#f97316',
  },
  medium: {
    bg: 'rgba(234, 179, 8, 0.14)',
    text: '#facc15',
    border: 'rgba(234, 179, 8, 0.42)',
    dot: '#eab308',
  },
  low: {
    bg: 'rgba(56, 189, 248, 0.14)',
    text: '#38bdf8',
    border: 'rgba(56, 189, 248, 0.42)',
    dot: '#38bdf8',
  },
  info: {
    bg: 'rgba(148, 163, 184, 0.14)',
    text: '#94a3b8',
    border: 'rgba(148, 163, 184, 0.35)',
    dot: '#94a3b8',
  },
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEV_STYLES[severity] || SEV_STYLES.info
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider"
      style={{ background: s.bg, color: s.text, border: `1px solid ${s.border}` }}
    >
      <span className="w-1.5 h-1.5 rounded-full" style={{ background: s.dot }} aria-hidden="true" />
      {severity}
    </span>
  )
}

const STATUS_LABELS: Record<ReviewStatus, { label: string; color: string }> = {
  needs_review: { label: 'Needs Review', color: '#f59e0b' },
  confirmed: { label: 'Confirmed', color: '#f43f5e' },
  false_positive: { label: 'False Positive', color: '#64748b' },
  accepted_risk: { label: 'Accepted Risk', color: '#a855f7' },
  remediated: { label: 'Remediated', color: '#10b981' },
}

export function StatusPill({ status }: { status: ReviewStatus }) {
  const cfg = STATUS_LABELS[status] || STATUS_LABELS.needs_review
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold"
      style={{
        background: `${cfg.color}1c`,
        color: cfg.color,
        border: `1px solid ${cfg.color}44`,
      }}
    >
      {cfg.label}
    </span>
  )
}
