import { CheckCircle2, Cloud, Cpu, Database, Monitor, Moon, Sun, Upload, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import type { HealthResponse, ScanRun } from '../types'
import { applyTheme, getSystemTheme, type ThemeChoice } from '../utils/theme'

interface SettingsViewProps {
  health: HealthResponse | null
  theme: ThemeChoice
  onThemeChange: (next: ThemeChoice) => void
  onZapImported: (scan: ScanRun) => void
}

export function SettingsView({
  health,
  theme,
  onThemeChange,
  onZapImported,
}: SettingsViewProps) {
  const [dbUrl, setDbUrl] = useState('')
  const [dbTestResult, setDbTestResult] = useState<{
    ok: boolean
    message: string
    masked_url: string
  } | null>(null)
  const [testingDb, setTestingDb] = useState(false)
  const [zapStatus, setZapStatus] = useState<{ ok: boolean; text: string } | null>(null)
  const [uploadingZap, setUploadingZap] = useState(false)
  const [sysTheme, setSysTheme] = useState<'dark' | 'light'>(() => getSystemTheme())

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = (e: MediaQueryListEvent) => {
      setSysTheme(e.matches ? 'dark' : 'light')
    }
    setSysTheme(mq.matches ? 'dark' : 'light')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const handleSelectTheme = (choice: ThemeChoice) => {
    applyTheme(choice)
    onThemeChange(choice)
  }

  const handleTestDb = async () => {
    const trimmed = dbUrl.trim()
    if (!trimmed) return
    setTestingDb(true)
    setDbTestResult(null)
    try {
      const res = await api.testDatabase(trimmed)
      setDbTestResult(res)
    } catch (err) {
      setDbTestResult({
        ok: false,
        masked_url: trimmed,
        message: err instanceof Error ? err.message : 'Connection test failed.',
      })
    } finally {
      setTestingDb(false)
    }
  }

  const handleZapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setUploadingZap(true)
    setZapStatus(null)
    try {
      const scan = await api.importZapJson(file)
      setZapStatus({
        ok: true,
        text: `Imported ${scan.summary.total_findings} OWASP ZAP passive findings (${scan.scan_id}).`,
      })
      onZapImported(scan)
    } catch (err) {
      setZapStatus({
        ok: false,
        text: err instanceof Error ? err.message : 'Failed to parse ZAP JSON report.',
      })
    } finally {
      setUploadingZap(false)
      e.target.value = ''
    }
  }

  return (
    <div className="space-y-4 sm:space-y-6 min-w-0">
      {/* Three-State Appearance Control (Modern Web Guidance) */}
      <div className="sentinel-card p-4 sm:p-5 space-y-3">
        <h2 className="text-sm font-bold">Interface Color Scheme</h2>
        <p className="text-xs text-[var(--text-secondary)]">
          Follows your OS preference by default using CSS <code>color-scheme: light dark</code> and <code>light-dark()</code> tokens.
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-xl">
          {(
            [
              { id: 'system', label: `System (Currently ${sysTheme})`, icon: Monitor },
              { id: 'dark', label: 'Dark Tactical', icon: Moon },
              { id: 'light', label: 'Light Clean', icon: Sun },
            ] as const
          ).map((opt) => {
            const Icon = opt.icon
            const active = theme === opt.id
            return (
              <button
                key={opt.id}
                type="button"
                aria-pressed={active}
                onClick={() => handleSelectTheme(opt.id)}
                className={`p-3 rounded-xl border flex items-center gap-2.5 text-xs font-semibold cursor-pointer transition-colors ${
                  active
                    ? 'tone-cyan'
                    : 'bg-[var(--bg-surface-elevated)] border-[var(--border-subtle)] text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)]'
                }`}
              >
                <Icon
                  className="w-4 h-4 shrink-0"
                  style={{ color: active ? 'var(--tone-cyan-text)' : 'var(--accent-cyan)' }}
                  aria-hidden="true"
                />
                <span className="truncate">{opt.label}</span>
              </button>
            )
          })}
        </div>
      </div>

      {/* Database & Altare.gg Free Tier Connector */}
      <div className="sentinel-card p-4 sm:p-5 space-y-4 min-w-0">
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="min-w-0">
            <h2 className="text-sm font-bold flex items-center gap-2">
              <Database
                className="w-4 h-4 shrink-0"
                style={{ color: 'var(--tone-cyan-text)' }}
                aria-hidden="true"
              />
              Database Backend &amp; Altare.gg Free-Tier Cloud Storage
            </h2>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Zero-config SQLite runs locally by default. Point <code>SENTINEL_DATABASE_URL</code> in <code>.env</code> to a PostgreSQL or MySQL instance hosted on Altare.gg&apos;s free tier (4–6 GB RAM / 10–15 GB storage) for persistent cloud storage!
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 text-xs font-mono font-semibold px-3 py-1 rounded-full tone-emerald shrink-0">
            <Cloud className="w-3.5 h-3.5" aria-hidden="true" /> Active: {health?.database.backend || 'sqlite'}
          </span>
        </div>

        <div className="sentinel-card-elevated p-3 text-xs font-mono text-[var(--text-secondary)] min-w-0 overflow-x-auto break-all">
          Current URL:{' '}
          <span className="text-[var(--text-primary)] break-all">
            {health?.database.masked_url || 'loading...'}
          </span>
        </div>

        <div className="space-y-2">
          <label htmlFor="db-url-tester" className="block text-xs font-semibold">
            Test Remote / Altare.gg SQLAlchemy Connection String
          </label>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              id="db-url-tester"
              type="text"
              value={dbUrl}
              onChange={(e) => setDbUrl(e.target.value)}
              placeholder="postgresql+psycopg://user:password@host:5432/sentinel"
              className="sentinel-input font-mono !text-xs flex-1 min-w-0"
            />
            <button
              type="button"
              disabled={testingDb || !dbUrl.trim()}
              onClick={handleTestDb}
              className="btn-primary-sentinel w-full sm:w-auto min-h-[42px] sm:min-h-0 px-4 py-2 rounded-lg text-xs font-bold cursor-pointer disabled:opacity-50 shrink-0"
            >
              {testingDb ? 'Testing...' : 'Test Connection'}
            </button>
          </div>
          {dbTestResult && (
            <div
              role={dbTestResult.ok ? 'status' : 'alert'}
              className={`rounded-lg p-3 text-xs flex items-center gap-2 font-medium ${
                dbTestResult.ok ? 'tone-emerald' : 'tone-rose'
              }`}
            >
              {dbTestResult.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
              )}
              <span className="min-w-0 break-words">{dbTestResult.message}</span>
            </div>
          )}
        </div>
      </div>

      {/* AI Triage Provider & OWASP ZAP Importer */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 sm:gap-6">
        <div className="sentinel-card p-4 sm:p-5 space-y-3 min-w-0">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Cpu
              className="w-4 h-4 shrink-0"
              style={{ color: 'var(--tone-indigo-text)' }}
              aria-hidden="true"
            />
            AI Triage Provider Status
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Active Engine:{' '}
            <code
              className="font-semibold"
              style={{ color: 'var(--tone-cyan-text)' }}
            >
              {health?.ai.active_provider || 'deterministic_baseline'}
            </code>{' '}
            (<code>{health?.ai.active_model || 'rules-only'}</code>). Add <code>GEMINI_API_KEY</code>,{' '}
            <code>OPENAI_API_KEY</code>, or <code>ANTHROPIC_API_KEY</code> to <code>.env</code> for live LLM triage; Sentinel automatically runs grounded deterministic triage offline when no key is set.
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
            {Object.entries(health?.ai.configured_providers || {}).map(([name, ready]) => (
              <div
                key={name}
                className="sentinel-card-elevated p-2.5 flex items-center justify-between gap-2"
              >
                <span className="font-mono capitalize truncate">{name.replace('_', ' ')}</span>
                <span
                  className="font-semibold shrink-0"
                  style={{ color: ready ? 'var(--tone-emerald-text)' : 'var(--text-secondary)' }}
                >
                  {ready ? 'Ready' : 'Key unset'}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="sentinel-card p-4 sm:p-5 space-y-3 min-w-0">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Upload
              className="w-4 h-4 shrink-0"
              style={{ color: 'var(--tone-amber-text)' }}
              aria-hidden="true"
            />
            OWASP ZAP Baseline Passive JSON Importer
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Upload any official OWASP ZAP Baseline JSON report (<code>zap-baseline.py -J report.json</code>) to normalize alerts into Sentinel&apos;s common schema, run grounded AI triage, and include in retest diffs.
          </p>
          <div className="text-[11px] font-mono text-[var(--text-secondary)] break-words">
            Adapter mode: {health?.zap_adapter.mode || 'json_import_and_native_passive_checks'}
          </div>
          <label className="w-full sm:w-auto min-h-[44px] sm:min-h-0 inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-bold tone-amber hover:brightness-95 cursor-pointer">
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            {uploadingZap ? 'Importing ZAP JSON...' : 'Choose OWASP ZAP .json Report'}
            <input
              type="file"
              accept=".json,application/json"
              onChange={handleZapUpload}
              className="hidden"
            />
          </label>
          {zapStatus && (
            <div
              role={zapStatus.ok ? 'status' : 'alert'}
              className={`rounded-lg p-3 text-xs font-mono font-medium flex items-center gap-2 ${
                zapStatus.ok ? 'tone-cyan' : 'tone-rose'
              }`}
            >
              {zapStatus.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
              )}
              <span className="min-w-0 break-words">{zapStatus.text}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
