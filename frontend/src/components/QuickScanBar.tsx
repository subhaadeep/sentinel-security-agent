import {
  Check,
  ChevronDown,
  Cpu,
  FlaskConical,
  Globe,
  Loader2,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Zap,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { ScanModuleMeta, ScopeConfig } from '../types'
import {
  ALL_SCAN_MODULE_IDS,
  SCAN_MODULES,
  getPresetModules,
  sameModuleSet,
  type ScanModuleId,
} from '../utils/scanModules'

interface QuickScanBarProps {
  onLaunch: (scope: Partial<ScopeConfig>) => Promise<void>
  onLaunchDojo: (mode: 'vulnerable' | 'remediated', deepScan?: boolean) => void
  isScanning: boolean
  availableModules?: ScanModuleMeta[]
  currentTargetUrl?: string
  compact?: boolean
}

const SCAN_MODES = [
  {
    id: 'passive_quick',
    label: 'Quick Passive',
    hint: '10 pages · depth 1 · 25 req',
    max_pages: 10,
    max_depth: 1,
    max_requests: 25,
    icon: Zap,
    isDeep: false,
  },
  {
    id: 'passive_standard',
    label: 'Standard',
    hint: '25 pages · depth 2 · 60 req',
    max_pages: 25,
    max_depth: 2,
    max_requests: 60,
    icon: ShieldCheck,
    isDeep: false,
  },
  {
    id: 'deep_scan',
    label: 'Deep Scan',
    hint: 'All 8 engines · 35 pages · depth 3 · 100 req',
    max_pages: 35,
    max_depth: 3,
    max_requests: 100,
    icon: Radar,
    isDeep: true,
  },
  {
    id: 'api_surface',
    label: 'API & Surface',
    hint: 'API, OpenAPI, GraphQL, exposed files · 60 req',
    max_pages: 20,
    max_depth: 2,
    max_requests: 60,
    icon: Cpu,
    isDeep: false,
  },
  {
    id: 'strict_compliance',
    label: 'ISO/NIST',
    hint: '20 pages · 1 req/s conservative',
    max_pages: 20,
    max_depth: 2,
    max_requests: 40,
    icon: Lock,
    isDeep: false,
  },
] as const

type ScanModeId = (typeof SCAN_MODES)[number]['id']

function normalizeTargetUrl(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  if (/^https?:\/\//i.test(trimmed)) return trimmed
  return `https://${trimmed}`
}

function isValidTargetInput(raw: string): { ok: boolean; normalized: string; host: string; reason?: string } {
  const normalized = normalizeTargetUrl(raw)
  if (!normalized) {
    return {
      ok: false,
      normalized: '',
      host: '',
      reason: 'Enter a website domain or URL (e.g. example.com or https://nyutron.com).',
    }
  }
  try {
    const u = new URL(normalized)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { ok: false, normalized, host: '', reason: 'Only http:// and https:// targets are supported.' }
    }
    const host = u.hostname
    const isLocal = host === 'localhost' || host === '127.0.0.1'
    if (!isLocal && !host.includes('.')) {
      return { ok: false, normalized, host: '', reason: 'Enter a valid domain name (e.g. example.com).' }
    }
    return { ok: true, normalized: u.toString(), host }
  } catch {
    return { ok: false, normalized, host: '', reason: 'Enter a valid domain or URL (e.g. example.com).' }
  }
}

export function QuickScanBar({
  onLaunch,
  onLaunchDojo,
  isScanning,
  availableModules,
  currentTargetUrl,
  compact = false,
}: QuickScanBarProps) {
  const moduleCatalog = (availableModules?.length
    ? availableModules.filter((m): m is ScanModuleMeta & { id: ScanModuleId } =>
        ALL_SCAN_MODULE_IDS.includes(m.id as ScanModuleId),
      )
    : SCAN_MODULES
  )
  const catalogToRender = moduleCatalog.length > 0 ? moduleCatalog : SCAN_MODULES
  const inputRef = useRef<HTMLInputElement>(null)
  const authRefCheckbox = useRef<HTMLInputElement>(null)

  const [urlInput, setUrlInput] = useState('')
  const [profile, setProfile] = useState<ScanModeId>('passive_standard')
  const [selectedModules, setSelectedModules] = useState<ScanModuleId[]>(() =>
    getPresetModules('passive_standard'),
  )
  const [isCustomModules, setIsCustomModules] = useState(false)
  const [authorized, setAuthorized] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  // Advanced Scope Options drawer state
  const [engagementId, setEngagementId] = useState('NYUTRON-2026-SENTINEL')
  const [operator, setOperator] = useState('Subhadeep Chowdhury')
  const [approver, setApprover] = useState('Jeet B. Lahiri (Nyutron Labs)')
  const [excludedPaths, setExcludedPaths] = useState('/logout, /admin, /delete')
  const [enableAi, setEnableAi] = useState(true)
  const [allowLocalhost, setAllowLocalhost] = useState(false)

  useEffect(() => {
    const el = inputRef.current
    if (!el) return
    if (!urlInput.trim()) {
      el.setCustomValidity('')
      return
    }
    const res = isValidTargetInput(urlInput)
    el.setCustomValidity(res.ok ? '' : res.reason || 'Invalid URL')
  }, [urlInput])

  const busy = isScanning || submitting
  const activeMode = SCAN_MODES.find((m) => m.id === profile) || SCAN_MODES[1]
  const allEightSelected = selectedModules.length === ALL_SCAN_MODULE_IDS.length
  const effectiveDeepScan = profile === 'deep_scan' || allEightSelected

  const handleSelectMode = (modeId: ScanModeId) => {
    setProfile(modeId)
    setSelectedModules(getPresetModules(modeId))
    setIsCustomModules(false)
    setError('')
  }

  const handleToggleModule = (modId: ScanModuleId) => {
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
      const matched = SCAN_MODES.find((m) => sameModuleSet(ordered, getPresetModules(m.id)))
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

    const check = isValidTargetInput(urlInput)
    if (!check.ok) {
      inputRef.current?.setCustomValidity(check.reason || 'Invalid URL')
      inputRef.current?.reportValidity()
      setError(check.reason || 'Enter a valid website URL.')
      inputRef.current?.focus()
      return
    }

    if (selectedModules.length === 0) {
      setError('Select at least one scan module before launching an assessment.')
      return
    }

    if (!authorized) {
      setError('Confirm written authorization below before launching a scan.')
      authRefCheckbox.current?.focus()
      return
    }

    const isLocalHost = check.host === 'localhost' || check.host === '127.0.0.1'
    if (isLocalHost && !allowLocalhost) {
      setError('Localhost targets require enabling "Allow Localhost" inside Advanced Scope Options.')
      return
    }

    setSubmitting(true)
    try {
      await onLaunch({
        target_url: check.normalized,
        allowed_domains: [check.host],
        excluded_paths: excludedPaths
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        profile: effectiveDeepScan ? 'deep_scan' : profile,
        deep_scan: effectiveDeepScan,
        scan_modules: selectedModules,
        max_pages: effectiveDeepScan ? Math.max(activeMode.max_pages, 35) : activeMode.max_pages,
        max_depth: effectiveDeepScan ? Math.max(activeMode.max_depth, 3) : activeMode.max_depth,
        max_requests: effectiveDeepScan
          ? Math.max(activeMode.max_requests, 100)
          : activeMode.max_requests,
        allow_localhost: allowLocalhost,
        written_authorization_confirmed: true,
        engagement_id: engagementId.trim() || 'LOCAL-ASSESSMENT',
        operator: operator.trim() || 'Sentinel Operator',
        approver: approver.trim() || 'Engagement Lead',
        authorization_reference: 'Quick-Scan Written Authorization Gate',
        enable_ai_triage: enableAi,
      })
      setUrlInput(check.normalized)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to launch assessment')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section
      aria-label="Quick Website Security Assessment"
      className={`quick-scan-surface cyber-grid-bg ${compact ? 'p-3.5 sm:p-5' : 'p-4 sm:p-6'} animate-panel-in`}
    >
      <form onSubmit={handleSubmit} noValidate className="space-y-3">
        {/* Top Row: Heading hint + 1-click Mode Pills */}
        <div className="flex items-center justify-between gap-2.5 flex-wrap">
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider ${
                effectiveDeepScan ? 'pill-deep-active' : 'tone-cyan'
              }`}
            >
              <Sparkles className="w-3 h-3" aria-hidden="true" />
              {effectiveDeepScan ? 'Deep Scan · 8 Engines' : 'Passive Assessment'}
            </span>
            <span className="text-xs text-[var(--text-secondary)] truncate hidden md:inline">
              {currentTargetUrl && compact
                ? 'Run a new assessment on any authorized domain'
                : 'Enter a domain — https:// is added automatically'}
            </span>
          </div>

          <div
            role="group"
            aria-label="Scan Mode Presets"
            className="flex items-center gap-1.5 flex-nowrap overflow-x-auto no-scrollbar pb-0.5 max-w-full sm:flex-wrap sm:overflow-visible sm:pb-0"
          >
            {SCAN_MODES.map((m) => {
              const Icon = m.icon
              const selected = !isCustomModules && profile === m.id
              const cls = m.isDeep
                ? selected
                  ? 'pill-deep-active'
                  : 'pill-deep-idle'
                : selected
                  ? 'tone-cyan shadow-xs'
                  : 'text-[var(--text-secondary)] bg-[var(--bg-surface-elevated)] border border-[var(--border-subtle)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)]'
              return (
                <button
                  key={m.id}
                  type="button"
                  aria-pressed={selected}
                  disabled={busy}
                  onClick={() => handleSelectMode(m.id)}
                  title={m.hint}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-all cursor-pointer disabled:opacity-50 whitespace-nowrap ${cls}`}
                >
                  <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
                  {m.label}
                </button>
              )
            })}

            <button
              type="button"
              disabled={busy}
              onClick={() => onLaunchDojo('vulnerable', false)}
              title="Run an instant 1-click scan against the built-in vulnerable Sentinel Dojo lab"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-semibold tone-amber hover:brightness-105 transition-all cursor-pointer disabled:opacity-50 whitespace-nowrap"
            >
              <FlaskConical className="w-3 h-3 shrink-0" aria-hidden="true" />
              Demo Lab
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={() => onLaunchDojo('vulnerable', true)}
              title="Run an instant 8-engine Deep Scan against the built-in vulnerable Sentinel Dojo lab"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-semibold pill-deep-idle transition-all cursor-pointer disabled:opacity-50 whitespace-nowrap"
            >
              <Radar className="w-3 h-3 shrink-0" aria-hidden="true" />
              Deep Demo
            </button>
          </div>
        </div>

        {/* Main URL Input + Assess CTA */}
        <div className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-start">
          <div className="flex-1 min-w-0">
            <div className="relative">
              <label htmlFor="quick-scan-url" className="visually-hidden">
                Target website URL or domain
              </label>
              <Globe
                className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                ref={inputRef}
                id="quick-scan-url"
                type="text"
                inputMode="url"
                autoComplete="url"
                spellCheck={false}
                required
                disabled={busy}
                value={urlInput}
                onChange={(e) => {
                  setUrlInput(e.target.value)
                  if (error) setError('')
                }}
                placeholder="example.com or https://nyutron.com"
                className={`sentinel-input font-mono !pl-10 !pr-4 ${
                  compact ? '!py-2.5 !text-sm' : '!py-3 !text-[15px]'
                }`}
                aria-describedby="quick-scan-auth-help"
              />
              <div className="field-error-msg">
                Enter a valid domain or URL (for example, example.com or https://nyutron.com).
              </div>
            </div>
          </div>

          <button
            type="submit"
            disabled={busy}
            className={`w-full sm:w-auto min-h-[44px] rounded-xl font-bold inline-flex items-center justify-center gap-2 shrink-0 cursor-pointer transition-all ${
              effectiveDeepScan ? 'pill-deep-active hover:brightness-110' : 'btn-primary-sentinel'
            } ${compact ? 'px-5 py-2.5 text-sm' : 'px-6 py-3 text-sm'}`}
          >
            {busy ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                {isScanning ? 'Scanning…' : 'Starting…'}
              </>
            ) : effectiveDeepScan ? (
              <>
                <Radar className="w-4 h-4" aria-hidden="true" />
                Run Deep Scan
              </>
            ) : (
              <>
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                Assess Website
              </>
            )}
          </button>
        </div>

        {/* Interactive Scan Modules Toggle Strip (8 Engines) */}
        <div
          className="rounded-xl p-2.5 border"
          style={{
            background: 'color-mix(in srgb, var(--bg-surface-elevated) 85%, transparent)',
            borderColor: 'var(--border-subtle)',
          }}
        >
          <div className="flex items-center justify-between gap-2 mb-2 flex-wrap">
            <div className="flex items-center gap-2 min-w-0">
              <span className="text-[10.5px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                Scan Modules
              </span>
              <span
                className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded-full ${
                  allEightSelected ? 'tone-indigo' : isCustomModules ? 'tone-amber' : 'tone-cyan'
                }`}
              >
                {selectedModules.length}/{SCAN_MODULES.length} active
                {isCustomModules ? ' · custom' : ''}
              </span>
            </div>
            <div className="flex items-center gap-2 text-[11px]">
              <button
                type="button"
                disabled={busy || allEightSelected}
                onClick={() => handleSelectMode('deep_scan')}
                className="font-semibold hover:underline cursor-pointer disabled:opacity-45 disabled:no-underline"
                style={{ color: 'var(--tone-indigo-text)' }}
              >
                Select All 8
              </button>
              <span className="text-[var(--text-muted)]" aria-hidden="true">
                ·
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => handleSelectMode('passive_standard')}
                className="font-semibold text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:underline cursor-pointer disabled:opacity-45"
              >
                Reset
              </button>
            </div>
          </div>

          <div
            role="group"
            aria-label="Scan Engine Modules"
            className="flex flex-wrap gap-1.5"
          >
            {catalogToRender.map((mod) => {
              const active = selectedModules.includes(mod.id)
              return (
                <button
                  key={mod.id}
                  type="button"
                  aria-pressed={active}
                  disabled={busy}
                  title={mod.description}
                  onClick={() => handleToggleModule(mod.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 sm:py-1 rounded-full text-[11px] font-semibold transition-all cursor-pointer disabled:opacity-50 whitespace-nowrap border ${
                    active
                      ? effectiveDeepScan
                        ? 'tone-indigo'
                        : 'tone-cyan'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]'
                  }`}
                >
                  {active ? (
                    <Check className="w-3 h-3 shrink-0" aria-hidden="true" />
                  ) : (
                    <span
                      className="w-2 h-2 rounded-full border border-current opacity-50 shrink-0"
                      aria-hidden="true"
                    />
                  )}
                  {mod.label}
                </button>
              )
            })}
          </div>
        </div>

        {/* Inline Authorization Checkbox + Hint */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-0.5">
          <label
            id="quick-scan-auth-help"
            className="inline-flex items-start sm:items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer select-none"
          >
            <input
              ref={authRefCheckbox}
              type="checkbox"
              checked={authorized}
              disabled={busy}
              onChange={(e) => {
                setAuthorized(e.target.checked)
                if (error) setError('')
              }}
              className="w-4 h-4 mt-0.5 sm:mt-0 accent-sky-600 rounded shrink-0"
            />
            <span>
              I confirm <strong className="text-[var(--text-primary)]">written authorization</strong> to run a passive, non-destructive assessment on this target.
            </span>
          </label>

          <span className="text-[11px] font-mono text-[var(--text-muted)] shrink-0">
            {isCustomModules ? `Custom (${selectedModules.length} engines)` : activeMode.hint}
          </span>
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-xl px-3.5 py-2.5 text-xs font-medium tone-rose flex items-center gap-2"
          >
            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {/* Expandable Advanced Scope Options Drawer */}
        <details
          className="sentinel-details group border-t pt-2.5"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <summary className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer select-none rounded-md py-0.5 px-1 -ml-1">
            <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
            Advanced Scope Options
            <ChevronDown className="w-3.5 h-3.5 details-chevron" aria-hidden="true" />
          </summary>

          <div
            className="mt-3 pt-3 border-t grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <div>
              <label
                htmlFor="qs-engagement"
                className="block text-[11px] font-semibold text-[var(--text-secondary)] mb-1"
              >
                Engagement ID
              </label>
              <input
                id="qs-engagement"
                type="text"
                value={engagementId}
                onChange={(e) => setEngagementId(e.target.value)}
                className="sentinel-input !py-1.5 !text-xs font-mono"
              />
            </div>

            <div>
              <label
                htmlFor="qs-operator"
                className="block text-[11px] font-semibold text-[var(--text-secondary)] mb-1"
              >
                Operator
              </label>
              <input
                id="qs-operator"
                type="text"
                value={operator}
                onChange={(e) => setOperator(e.target.value)}
                className="sentinel-input !py-1.5 !text-xs"
              />
            </div>

            <div>
              <label
                htmlFor="qs-approver"
                className="block text-[11px] font-semibold text-[var(--text-secondary)] mb-1"
              >
                Approver
              </label>
              <input
                id="qs-approver"
                type="text"
                value={approver}
                onChange={(e) => setApprover(e.target.value)}
                className="sentinel-input !py-1.5 !text-xs"
              />
            </div>

            <div>
              <label
                htmlFor="qs-excluded"
                className="block text-[11px] font-semibold text-[var(--text-secondary)] mb-1"
              >
                Excluded Paths
              </label>
              <input
                id="qs-excluded"
                type="text"
                value={excludedPaths}
                onChange={(e) => setExcludedPaths(e.target.value)}
                placeholder="/logout, /admin, /delete"
                className="sentinel-input !py-1.5 !text-xs font-mono"
              />
            </div>

            <div className="sm:col-span-2 lg:col-span-4 flex flex-wrap items-center gap-5 pt-1 text-xs">
              <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={enableAi}
                  onChange={(e) => setEnableAi(e.target.checked)}
                  className="w-4 h-4 accent-sky-600"
                />
                <span>
                  <strong className="text-[var(--text-primary)]">AI Triage</strong> — bounded explanations &amp; evidence citations
                </span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={allowLocalhost}
                  onChange={(e) => setAllowLocalhost(e.target.checked)}
                  className="w-4 h-4 accent-sky-600"
                />
                <span>
                  <strong className="text-[var(--text-primary)]">Allow Localhost</strong> — permit 127.0.0.1 / localhost lab targets
                </span>
              </label>
            </div>
          </div>
        </details>
      </form>
    </section>
  )
}
