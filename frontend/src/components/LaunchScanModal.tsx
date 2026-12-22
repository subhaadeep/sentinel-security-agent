import { Shield, ShieldAlert, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { ScopeConfig } from '../types'

interface LaunchScanModalProps {
  open: boolean
  onClose: () => void
  onLaunch: (scope: Partial<ScopeConfig>) => Promise<void>
}

const PROFILES = [
  {
    id: 'passive_quick',
    name: 'Passive Quick',
    desc: '10 pages • depth 1 • 25 req budget',
    max_pages: 10,
    max_depth: 1,
    max_requests: 25,
    allow_localhost: false,
  },
  {
    id: 'passive_standard',
    name: 'Passive Standard',
    desc: '25 pages • depth 2 • 60 req budget',
    max_pages: 25,
    max_depth: 2,
    max_requests: 60,
    allow_localhost: false,
  },
  {
    id: 'strict_compliance',
    name: 'ISO / NIST Compliance',
    desc: '20 pages • 1 req/s conservative budget',
    max_pages: 20,
    max_depth: 2,
    max_requests: 40,
    allow_localhost: false,
  },
  {
    id: 'lab_controlled',
    name: 'Controlled Local Lab',
    desc: 'Localhost enabled • synthetic target',
    max_pages: 30,
    max_depth: 2,
    max_requests: 80,
    allow_localhost: true,
  },
]

export function LaunchScanModal({ open, onClose, onLaunch }: LaunchScanModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [targetUrl, setTargetUrl] = useState('https://example.com/')
  const [profile, setProfile] = useState('passive_standard')
  const [excludedPaths, setExcludedPaths] = useState('/logout, /admin, /delete')
  const [engagementId, setEngagementId] = useState('NYUTRON-2026-SENTINEL')
  const [operator, setOperator] = useState('Subhadeep Chowdhury')
  const [approver, setApprover] = useState('Jeet B. Lahiri (Nyutron Labs)')
  const [authRef, setAuthRef] = useState('Written RoE / Internship Scope Memo')
  const [allowLocalhost, setAllowLocalhost] = useState(false)
  const [enableAi, setEnableAi] = useState(true)
  const [authorized, setAuthorized] = useState(false)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (open && !dialog.open) {
      setError('')
      dialog.showModal()
    } else if (!open && dialog.open) {
      dialog.close()
    }
  }, [open])

  const selectProfile = (id: string) => {
    setProfile(id)
    const p = PROFILES.find((x) => x.id === id)
    if (p) setAllowLocalhost(p.allow_localhost)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (!authorized) {
      setError('ScopeGuard requires explicit written authorization confirmation before scanning.')
      return
    }
    const p = PROFILES.find((x) => x.id === profile) || PROFILES[1]
    setSubmitting(true)
    try {
      const host = new URL(targetUrl).hostname
      await onLaunch({
        target_url: targetUrl.trim(),
        allowed_domains: [host],
        excluded_paths: excludedPaths
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        profile,
        max_pages: p.max_pages,
        max_depth: p.max_depth,
        max_requests: p.max_requests,
        allow_localhost: allowLocalhost,
        written_authorization_confirmed: true,
        engagement_id: engagementId.trim() || 'LOCAL-ASSESSMENT',
        operator: operator.trim() || 'Sentinel Operator',
        approver: approver.trim() || 'Engagement Lead',
        authorization_reference: authRef.trim() || 'Written Scope Approval',
        enable_ai_triage: enableAi,
      })
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to launch scan')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <dialog
      ref={dialogRef}
      className="sentinel-dialog !max-w-2xl"
      aria-labelledby="launch-scan-title"
      onClose={onClose}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <header
        className="px-6 py-4 border-b flex items-center justify-between"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/15 text-cyan-400 flex items-center justify-center">
            <Shield className="w-4 h-4" aria-hidden="true" />
          </div>
          <div>
            <h1 id="launch-scan-title" className="text-base font-bold">
              Launch Authorized Security Assessment
            </h1>
            <p className="text-xs text-[var(--text-secondary)]">
              Non-destructive passive checks with strict ScopeGuard allowlist enforcement.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="Close launch dialog"
          className="p-2 rounded-lg hover:bg-[var(--bg-surface-hover)] cursor-pointer"
        >
          <X className="w-5 h-5" aria-hidden="true" />
        </button>
      </header>

      <form onSubmit={handleSubmit} className="p-6 overflow-y-auto space-y-4">
        {/* Target URL */}
        <div>
          <label htmlFor="scan-target-url" className="block text-xs font-semibold mb-1">
            Authorized Target URL
          </label>
          <span id="scan-url-hint" className="block text-[11px] text-[var(--text-muted)] mb-1.5">
            Must start with https:// or http:// — ScopeGuard locks crawling strictly to this hostname.
          </span>
          <input
            id="scan-target-url"
            type="url"
            required
            pattern="https?://.+"
            aria-describedby="scan-url-hint"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://approved-target.example/"
            className="sentinel-input font-mono"
          />
          <div className="field-error-msg">
            Error: Enter a valid URL starting with https:// or http://.
          </div>
        </div>

        {/* Profile Selector */}
        <div>
          <div className="text-xs font-semibold mb-1.5">Safe Scan Profile</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {PROFILES.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => selectProfile(p.id)}
                className="text-left p-3 rounded-xl border transition-all cursor-pointer"
                style={{
                  borderColor: profile === p.id ? 'var(--accent-cyan)' : 'var(--border-subtle)',
                  background:
                    profile === p.id ? 'rgba(34, 211, 238, 0.10)' : 'var(--bg-surface-elevated)',
                }}
              >
                <div className="text-xs font-bold">{p.name}</div>
                <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">{p.desc}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label htmlFor="scan-engagement" className="block text-xs font-semibold mb-1">
              Engagement ID
            </label>
            <input
              id="scan-engagement"
              type="text"
              required
              value={engagementId}
              onChange={(e) => setEngagementId(e.target.value)}
              className="sentinel-input !py-2 !text-xs font-mono"
            />
          </div>
          <div>
            <label htmlFor="scan-excluded" className="block text-xs font-semibold mb-1">
              Excluded Paths (comma-separated)
            </label>
            <input
              id="scan-excluded"
              type="text"
              value={excludedPaths}
              onChange={(e) => setExcludedPaths(e.target.value)}
              className="sentinel-input !py-2 !text-xs font-mono"
            />
          </div>
          <div>
            <label htmlFor="scan-operator" className="block text-xs font-semibold mb-1">
              Operator
            </label>
            <input
              id="scan-operator"
              type="text"
              required
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
              className="sentinel-input !py-2 !text-xs"
            />
          </div>
          <div>
            <label htmlFor="scan-approver" className="block text-xs font-semibold mb-1">
              Approver / Guide
            </label>
            <input
              id="scan-approver"
              type="text"
              required
              value={approver}
              onChange={(e) => setApprover(e.target.value)}
              className="sentinel-input !py-2 !text-xs"
            />
          </div>
        </div>

        <div>
          <label htmlFor="scan-auth-ref" className="block text-xs font-semibold mb-1">
            Written Authorization Reference
          </label>
          <input
            id="scan-auth-ref"
            type="text"
            required
            value={authRef}
            onChange={(e) => setAuthRef(e.target.value)}
            className="sentinel-input !py-2 !text-xs"
          />
        </div>

        <div className="flex flex-wrap gap-4 text-xs">
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={enableAi}
              onChange={(e) => setEnableAi(e.target.checked)}
              className="accent-cyan-500 w-4 h-4"
            />
            Enable Bounded AI Triage &amp; Citation Verifier
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={allowLocalhost}
              onChange={(e) => setAllowLocalhost(e.target.checked)}
              className="accent-cyan-500 w-4 h-4"
            />
            Allow Localhost Lab Target (127.0.0.1)
          </label>
        </div>

        {/* Mandatory Written Authorization Gate */}
        <div className="rounded-xl p-3.5 border border-amber-500/35 bg-amber-500/10">
          <label className="flex items-start gap-2.5 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="accent-amber-500 w-4 h-4 mt-0.5 shrink-0"
            />
            <span>
              <strong className="text-amber-300">Mandatory Authorization Gate:</strong> I confirm
              written authorization exists for this target, no exploitation or credential attacks
              will be performed, and out-of-scope redirects will remain blocked.
            </span>
          </label>
        </div>

        {error && (
          <div className="rounded-lg p-3 bg-rose-500/15 border border-rose-500/35 text-xs text-rose-300 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            autoFocus
            onClick={() => dialogRef.current?.close()}
            className="px-4 py-2 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)] cursor-pointer"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="px-5 py-2 rounded-lg text-xs font-bold bg-gradient-to-r from-cyan-500 to-sky-500 text-slate-950 hover:brightness-110 disabled:opacity-50 cursor-pointer"
          >
            {submitting ? 'Arming ScopeGuard...' : 'Launch Authorized Scan'}
          </button>
        </div>
      </form>
    </dialog>
  )
}
