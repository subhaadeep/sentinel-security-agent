import { CheckCircle2, FileCode2, ShieldAlert, Sparkles, UserCheck, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { Finding, ReviewStatus } from '../types'
import { SeverityBadge, StatusPill } from './SeverityBadge'

interface FindingModalProps {
  finding: Finding | null
  onClose: () => void
  onSaveReview: (
    findingId: string,
    payload: { status: ReviewStatus; reviewer_notes: string; reviewed_by: string },
  ) => Promise<void>
}

export function FindingModal({ finding, onClose, onSaveReview }: FindingModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [status, setStatus] = useState<ReviewStatus>('needs_review')
  const [reviewer, setReviewer] = useState('Subhadeep Chowdhury')
  const [notes, setNotes] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState('')

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (finding) {
      setStatus(finding.status)
      setReviewer(finding.reviewed_by || 'Subhadeep Chowdhury')
      setNotes(finding.reviewer_notes || '')
      setSaveError('')
      if (!dialog.open) dialog.showModal()
    } else if (dialog.open) {
      dialog.close()
    }
  }, [finding])

  const handleSubmitReview = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!finding) return
    setSaving(true)
    setSaveError('')
    try {
      await onSaveReview(finding.finding_id, {
        status,
        reviewer_notes: notes,
        reviewed_by: reviewer,
      })
      onClose()
    } catch (err) {
      setSaveError(
        err instanceof Error
          ? `Could not save review decision: ${err.message}`
          : 'Could not save review decision. Please try again.',
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <dialog
      ref={dialogRef}
      className="sentinel-dialog"
      aria-labelledby="finding-dialog-title"
      onClose={onClose}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      {finding && (
        <>
          <header
            className="px-4 py-3.5 sm:px-6 sm:py-4 border-b flex items-start justify-between gap-3 sm:gap-4 shrink-0"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <div className="space-y-1.5 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <SeverityBadge severity={finding.severity} />
                <code className="text-xs px-2 py-0.5 rounded tone-cyan font-semibold">
                  {finding.finding_id}
                </code>
                <code className="text-xs px-2 py-0.5 rounded tone-slate">
                  {finding.check_id}
                </code>
                <StatusPill status={finding.status} />
              </div>
              <h1 id="finding-dialog-title" className="text-lg font-bold leading-snug">
                {finding.title}
              </h1>
              <p className="text-xs font-mono text-[var(--text-secondary)] break-all">
                {finding.asset} • Confidence: {Math.round(finding.confidence * 100)}% • Source:{' '}
                {finding.source}
              </p>
            </div>
            <button
              type="button"
              onClick={() => dialogRef.current?.close()}
              aria-label="Close finding inspector"
              className="min-w-[40px] min-h-[40px] flex items-center justify-center rounded-lg hover:bg-[var(--bg-surface-hover)] cursor-pointer shrink-0"
            >
              <X className="w-5 h-5" aria-hidden="true" />
            </button>
          </header>

          <div className="p-4 sm:p-6 overflow-y-auto space-y-4 sm:space-y-5">
            {/* Compliance Chips */}
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="px-2.5 py-1 rounded-lg tone-indigo font-semibold">
                {finding.compliance.owasp_top10_2025}
              </span>
              <span className="px-2.5 py-1 rounded-lg tone-cyan font-mono">
                {finding.compliance.owasp_wstg}
              </span>
              <span className="px-2.5 py-1 rounded-lg tone-slate font-mono">
                {finding.compliance.cwe_id}
              </span>
              {finding.compliance.iso27001_2022.map((iso) => (
                <span
                  key={iso}
                  className="px-2.5 py-1 rounded-lg tone-emerald font-mono"
                >
                  ISO 27001 {iso}
                </span>
              ))}
              {finding.compliance.nist_csf_2.map((n) => (
                <span
                  key={n}
                  className="px-2.5 py-1 rounded-lg tone-cyan font-mono"
                >
                  NIST CSF {n}
                </span>
              ))}
            </div>

            {/* Side-by-Side: AI Grounded Triage vs. Deterministic Raw Evidence */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="sentinel-card-elevated p-4 space-y-3">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <h2 className="text-sm font-bold flex items-center gap-1.5">
                    <Sparkles
                      className="w-4 h-4"
                      style={{ color: 'var(--tone-cyan-text)' }}
                      aria-hidden="true"
                    />
                    Bounded AI Triage
                  </h2>
                  {finding.ai_triage?.grounding_verified ? (
                    <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-full tone-emerald">
                      <CheckCircle2 className="w-3 h-3" aria-hidden="true" /> Grounding Verified
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-full tone-amber">
                      <ShieldAlert className="w-3 h-3" aria-hidden="true" /> Manual Review Flagged
                    </span>
                  )}
                </div>

                {finding.ai_triage ? (
                  <div className="space-y-3 text-xs leading-relaxed">
                    <p className="text-[var(--text-primary)]">{finding.ai_triage.explanation}</p>
                    <div>
                      <div className="font-semibold text-[var(--text-secondary)] mb-1">
                        Contextual Impact
                      </div>
                      <p className="text-[var(--text-secondary)]">
                        {finding.ai_triage.contextual_impact}
                      </p>
                    </div>
                    <div>
                      <div className="font-semibold text-[var(--text-secondary)] mb-1">
                        Staged Remediation Steps
                      </div>
                      <ol className="list-decimal list-inside space-y-1 text-[var(--text-primary)]">
                        {finding.ai_triage.remediation_steps.map((s, idx) => (
                          <li key={idx}>{s}</li>
                        ))}
                      </ol>
                    </div>
                    <div
                      className="pt-2 border-t text-[11px] space-y-1.5"
                      style={{ borderColor: 'var(--border-subtle)' }}
                    >
                      <div>
                        <span className="text-[var(--text-secondary)]">Uncertainty: </span>
                        <code
                          className="font-semibold px-1.5 py-0.5 rounded tone-amber"
                        >
                          {finding.ai_triage.uncertainty_label}
                        </code>{' '}
                        <span className="text-[var(--text-secondary)]">
                          — {finding.ai_triage.uncertainty_notes}
                        </span>
                      </div>
                      <div className="flex items-center flex-wrap gap-1">
                        <span className="text-[var(--text-secondary)] mr-0.5">Cited Evidence Keys:</span>
                        {finding.ai_triage.cited_evidence_keys.map((k) => (
                          <code
                            key={k}
                            className="px-1.5 py-0.5 rounded tone-cyan font-mono"
                          >
                            {k}
                          </code>
                        ))}
                      </div>
                      <div className="text-[var(--text-secondary)]">
                        Provider: {finding.ai_triage.provider} ({finding.ai_triage.model}) •{' '}
                        {finding.ai_triage.latency_ms.toFixed(1)} ms • Severity ceiling respected:{' '}
                        {finding.ai_triage.severity_ceiling_respected ? 'Yes' : 'Blocked override'}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="text-xs text-[var(--text-secondary)] space-y-2">
                    <p>{finding.impact}</p>
                    <p>
                      <strong className="text-[var(--text-primary)]">Recommendation:</strong>{' '}
                      {finding.recommendation}
                    </p>
                  </div>
                )}
              </div>

              <div className="sentinel-card-elevated p-4 space-y-3">
                <h2 className="text-sm font-bold flex items-center gap-1.5">
                  <FileCode2
                    className="w-4 h-4"
                    style={{ color: 'var(--tone-emerald-text)' }}
                    aria-hidden="true"
                  />
                  Immutable Deterministic Evidence
                </h2>
                <p className="text-[11px] text-[var(--text-secondary)]">
                  Preserved verbatim from deterministic checks. AI output never replaces or alters raw tool evidence.
                </p>
                <pre
                  className="rounded-xl p-3.5 text-[11px] overflow-x-auto max-h-72 text-slate-100"
                  style={{ background: 'var(--bg-code)' }}
                >
                  {JSON.stringify(finding.evidence, null, 2)}
                </pre>
                <div className="text-[11px] font-mono text-[var(--text-secondary)] break-all">
                  Fingerprint: {finding.fingerprint} • Reproducibility: {finding.reproducibility}
                </div>
              </div>
            </div>

            {/* Human-in-the-Loop Review Decision Form */}
            <form
              onSubmit={handleSubmitReview}
              className="sentinel-card-elevated p-4 space-y-3 border"
              style={{ borderColor: 'var(--border-strong)' }}
            >
              <div className="flex items-center gap-2">
                <UserCheck
                  className="w-4 h-4"
                  style={{ color: 'var(--tone-cyan-text)' }}
                  aria-hidden="true"
                />
                <h2 className="text-sm font-bold">Human Review &amp; Approval Gate</h2>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="review-status" className="block text-xs font-semibold mb-1">
                    Disposition Status
                  </label>
                  <select
                    id="review-status"
                    value={status}
                    onChange={(e) => setStatus(e.target.value as ReviewStatus)}
                    className="sentinel-input !py-2 !text-xs"
                  >
                    <option value="needs_review">Needs Review</option>
                    <option value="confirmed">Confirmed Vulnerability / Hardening Gap</option>
                    <option value="false_positive">False Positive (Exclude from Score)</option>
                    <option value="accepted_risk">Accepted Risk (Compensating Control)</option>
                    <option value="remediated">Remediated (Ready for Retest)</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="reviewer-name" className="block text-xs font-semibold mb-1">
                    Reviewer Name
                  </label>
                  <input
                    id="reviewer-name"
                    type="text"
                    required
                    value={reviewer}
                    onChange={(e) => setReviewer(e.target.value)}
                    className="sentinel-input !py-2 !text-xs"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="reviewer-notes" className="block text-xs font-semibold mb-1">
                  Audit Notes &amp; Compensating Control Rationale
                </label>
                <textarea
                  id="reviewer-notes"
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Document verification notes, ticket ID, or compensating WAF/proxy controls..."
                  className="sentinel-input !text-xs"
                />
              </div>

              {saveError && (
                <div
                  role="alert"
                  className="rounded-lg p-3 text-xs font-medium tone-rose flex items-center gap-2"
                >
                  <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{saveError}</span>
                </div>
              )}

              <div className="flex flex-col-reverse sm:flex-row sm:justify-end gap-2">
                <button
                  type="button"
                  autoFocus
                  onClick={() => dialogRef.current?.close()}
                  className="w-full sm:w-auto min-h-[42px] sm:min-h-0 px-4 py-2 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="btn-primary-sentinel w-full sm:w-auto min-h-[42px] sm:min-h-0 px-4 py-2 rounded-lg text-xs font-bold disabled:opacity-50 cursor-pointer"
                >
                  {saving ? 'Recording Decision...' : 'Record Review Decision'}
                </button>
              </div>
            </form>
          </div>
        </>
      )}
    </dialog>
  )
}
