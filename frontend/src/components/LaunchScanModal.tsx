import { Check, Cpu, Lock, Radar, Shield, ShieldAlert, ShieldCheck, X, Zap } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { ScanModuleMeta, ScopeConfig } from '../types'
import {
  ALL_SCAN_MODULE_IDS,
  SCAN_MODULES,
  getPresetModules,
  sameModuleSet,
  type ScanModuleId,
} from '../utils/scanModules'

interface LaunchScanModalProps {
  open: boolean
  availableModules?: ScanModuleMeta[]
  onClose: () => void
  onLaunch: (scope: Partial<ScopeConfig>) => Promise<void>
}

const PROFILES = [
  {
    id: 'passive_quick',
    name: 'Quick Passive',
    desc: '10 pages · depth 1 · 25 req budget',
    max_pages: 10,
    max_depth: 1,
    max_requests: 25,
    allow_localhost: false,
    icon: Zap,
    isDeep: false,
  },
  {
    id: 'passive_standard',
    name: 'Standard',
    desc: '25 pages · depth 2 · 60 req budget',
    max_pages: 25,
    max_depth: 2,
    max_requests: 60,
    allow_localhost: false,
    icon: ShieldCheck,
    isDeep: false,
  },
  {
    id: 'deep_scan',
    name: 'Deep Scan',
    desc: 'All 8 engines · 35 pages · depth 3 · 100 req',
    max_pages: 35,
    max_depth: 3,
    max_requests: 100,
    allow_localhost: false,
    icon: Radar,
    isDeep: true,
  },
  {
    id: 'api_surface',
    name: 'API & Surface',
    desc: 'OpenAPI, GraphQL, OPTIONS & exposed files',
    max_pages: 20,
    max_depth: 2,
    max_requests: 60,
    allow_localhost: false,
    icon: Cpu,
    isDeep: false,
  },
  {
    id: 'strict_compliance',
    name: 'ISO / NIST',
    desc: '20 pages · 1 req/s conservative budget',
    max_pages: 20,
    max_depth: 2,
    max_requests: 40,
    allow_localhost: false,
    icon: Lock,
    isDeep: false,
  },
  {
    id: 'lab_controlled',
    name: 'Demo / Local Lab',
    desc: 'Localhost enabled · synthetic target',
    max_pages: 30,
    max_depth: 2,
    max_requests: 80,
    allow_localhost: true,
    icon: Shield,
    isDeep: false,
  },
] as const

export function LaunchScanModal({ open, availableModules, onClose, onLaunch }: LaunchScanModalProps) {
  const moduleCatalog = (availableModules?.length
    ? availableModules.filter((m): m is ScanModuleMeta & { id: ScanModuleId } =>
        ALL_SCAN_MODULE_IDS.includes(m.id as ScanModuleId),
      )
    : SCAN_MODULES
  )
  const catalogToRender = moduleCatalog.length > 0 ? moduleCatalog : SCAN_MODULES
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [targetUrl, setTargetUrl] = useState('https://example.com/')
  const [profile, setProfile] = useState<string>('passive_standard')
  const [selectedModules, setSelectedModules] = useState<ScanModuleId[]>(() =>
    getPresetModules('passive_standard'),
  )
  const [isCustomModules, setIsCustomModules] = useState(false)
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
      setAuthorized(false)
      dialog.showModal()
    } else if (!open && dialog.open) {
      dialog.close()
    }
  }, [open])

  const allEightSelected = selectedModules.length === ALL_SCAN_MODULE_IDS.length
  const effectiveDeepScan = profile === 'deep_scan' || allEightSelected

  const selectProfile = (id: string) => {
    setProfile(id)
    setSelectedModules(getPresetModules(id))
    setIsCustomModules(false)
    const p = PROFILES.find((x) => x.id === id)
    if (p) setAllowLocalhost(p.allow_localhost)
    setError('')
  }

  const toggleModule = (modId: ScanModuleId) => {
    const exists = selectedModules.includes(modId)
    const next = exists
      ? selectedModules.filter((id) => id !== modId)
      : [...selectedModules, modId]
    const ordered = ALL_SCAN_MODULE_IDS.filter((id) => next.includes(id))

    setSelectedModules(ordered)
    if (ordered.length === ALL_SCAN_MODULE_IDS.length) {
      setProfile('deep_scan')
      setIsCustomModules(false)
    } else {
      const matched = PROFILES.find((p) => sameModuleSet(ordered, getPresetModules(p.id)))
      if (matched && !exists) {
        setProfile(matched.id)
        setIsCustomModules(false)
      } else {
        setIsCustomModules(true)
        if (profile === 'deep_scan') {
          setProfile('passive_standard')
        }
      }
    }
    if (error) setError('')
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (selectedModules.length === 0) {
      setError('Select at least one scan module before launching.')
      return
    }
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
        profile: effectiveDeepScan ? 'deep_scan' : profile,
        deep_scan: effectiveDeepScan,
        scan_modules: selectedModules,
        max_pages: effectiveDeepScan ? Math.max(p.max_pages, 35) : p.max_pages,
        max_depth: effectiveDeepScan ? Math.max(p.max_depth, 3) : p.max_depth,
        max_requests: effectiveDeepScan ? Math.max(p.max_requests, 100) : p.max_requests,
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
        className="px-4 py-3.5 sm:px-6 sm:py-4 border-b flex items-center justify-between gap-2 shrink-0"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center gap-2.5">
          <div
            className={`w-8 h-8 rounded-lg flex items-center justify-center ${
              effectiveDeepScan ? 'pill-deep-active' : 'tone-cyan'
            }`}
          >
            {effectiveDeepScan ? (
              <Radar className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Shield className="w-4 h-4" aria-hidden="true" />
            )}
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
          className="min-w-[40px] min-h-[40px] flex items-center justify-center rounded-lg hover:bg-[var(--bg-surface-hover)] cursor-pointer shrink-0"
        >
          <X className="w-5 h-5" aria-hidden="true" />
        </button>
      </header>

      <form onSubmit={handleSubmit} className="p-4 sm:p-6 overflow-y-auto space-y-4">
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
          <div className="flex items-center justify-between gap-2 mb-1.5">
            <div className="text-xs font-semibold">Safe Scan Profile</div>
            {effectiveDeepScan && (
              <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full pill-deep-active">
                Deep Scan Active
              </span>
            )}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {PROFILES.map((p) => {
              const Icon = p.icon
              const selected = !isCustomModules && profile === p.id
              return (
                <button
                  key={p.id}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => selectProfile(p.id)}
                  className={`text-left p-3 rounded-xl border transition-all cursor-pointer ${
                    p.isDeep
                      ? selected
                        ? 'pill-deep-active'
                        : 'pill-deep-idle'
                      : selected
                        ? 'tone-cyan'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-surface-elevated)] hover:bg-[var(--bg-surface-hover)] text-[var(--text-primary)]'
                  }`}
                >
                  <div className="flex items-center gap-1.5 text-xs font-bold">
                    <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    {p.name}
                  </div>
                  <div
                    className={`text-[11px] mt-0.5 ${
                      p.isDeep && selected ? 'text-white/90' : 'text-[var(--text-secondary)]'
                    }`}
                  >
                    {p.desc}
                  </div>
                </button>
              )
            })}
          </div>
        </div>

        {/* Modular Scan Engines Toggle Chips */}
        <div
          className="rounded-xl p-3 border space-y-2"
          style={{
            background: 'var(--bg-surface-elevated)',
            borderColor: 'var(--border-subtle)',
          }}
        >
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold">Scan Modules</span>
              <span
                className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                  allEightSelected ? 'tone-indigo' : isCustomModules ? 'tone-amber' : 'tone-cyan'
                }`}
              >
                {selectedModules.length}/{SCAN_MODULES.length}
                {isCustomModules ? ' · custom' : ''}
              </span>
            </div>
            <button
              type="button"
              onClick={() => selectProfile('deep_scan')}
              className="text-[11px] font-semibold hover:underline cursor-pointer"
              style={{ color: 'var(--tone-indigo-text)' }}
            >
              Enable All 8 (Deep Scan)
            </button>
          </div>
          <div role="group" aria-label="Modal Scan Engine Modules" className="flex flex-wrap gap-1.5">
            {catalogToRender.map((mod) => {
              const active = selectedModules.includes(mod.id)
              return (
                <button
                  key={mod.id}
                  type="button"
                  aria-pressed={active}
                  title={mod.description}
                  onClick={() => toggleModule(mod.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border cursor-pointer transition-all ${
                    active
                      ? effectiveDeepScan
                        ? 'tone-indigo'
                        : 'tone-cyan'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {active && <Check className="w-3 h-3 shrink-0" aria-hidden="true" />}
                  {mod.label}
                </button>
              )
            })}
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
              className="accent-sky-600 w-4 h-4"
            />
            Enable Bounded AI Triage &amp; Citation Verifier
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={allowLocalhost}
              onChange={(e) => setAllowLocalhost(e.target.checked)}
              className="accent-sky-600 w-4 h-4"
            />
            Allow Localhost Lab Target (127.0.0.1)
          </label>
        </div>

        {/* Mandatory Written Authorization Gate */}
        <div
          className="rounded-xl p-3.5 border"
          style={{
            background: 'var(--tone-amber-bg)',
            borderColor: 'var(--tone-amber-border)',
          }}
        >
          <label className="flex items-start gap-2.5 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="accent-amber-600 w-4 h-4 mt-0.5 shrink-0"
            />
            <span className="text-[var(--text-primary)]">
              <strong style={{ color: 'var(--tone-amber-text)' }}>
                Mandatory Authorization Gate:
              </strong>{' '}
              I confirm written authorization exists for this target, no exploitation or credential
              attacks will be performed, and out-of-scope redirects will remain blocked.
            </span>
          </label>
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-lg p-3 text-xs tone-rose flex items-center gap-2"
          >
            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            {error}
          </div>
        )}

        <div className="flex flex-col-reverse sm:flex-row sm:justify-end gap-2 pt-2">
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
            disabled={submitting}
            className={`w-full sm:w-auto min-h-[42px] sm:min-h-0 px-5 py-2 rounded-lg text-xs font-bold cursor-pointer disabled:opacity-50 ${
              effectiveDeepScan ? 'pill-deep-active hover:brightness-110' : 'btn-primary-sentinel'
            }`}
          >
            {submitting
              ? 'Arming ScopeGuard...'
              : effectiveDeepScan
                ? 'Launch Deep Scan (8 Engines)'
                : 'Launch Authorized Scan'}
          </button>
        </div>
      </form>
    </dialog>
  )
}
