import { CheckCircle2, Cloud, Cpu, Database, Monitor, Moon, Sun, Upload, XCircle } from 'lucide-react'
import { useState } from 'react'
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
  const [dbUrl, setDbUrl] = useState(
    'postgresql+psycopg://sentinel_user:password@your-altare-host:5432/sentinel',
  )
  const [dbTestResult, setDbTestResult] = useState<{
    ok: boolean
    message: string
    masked_url: string
  } | null>(null)
  const [testingDb, setTestingDb] = useState(false)
  const [zapMsg, setZapMsg] = useState('')
  const [uploadingZap, setUploadingZap] = useState(false)

  const sysTheme = getSystemTheme()

  const handleSelectTheme = (choice: ThemeChoice) => {
    applyTheme(choice)
    onThemeChange(choice)
  }

  const handleTestDb = async () => {
    setTestingDb(true)
    setDbTestResult(null)
    try {
      const res = await api.testDatabase(dbUrl)
      setDbTestResult(res)
    } catch (err) {
      setDbTestResult({
        ok: false,
        masked_url: dbUrl,
        message: err instanceof Error ? err.message : 'Test failed',
      })
    } finally {
      setTestingDb(false)
    }
  }

  const handleZapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setUploadingZap(true)
    setZapMsg('')
    try {
      const scan = await api.importZapJson(file)
      setZapMsg(`Imported ${scan.summary.total_findings} OWASP ZAP passive findings (${scan.scan_id}).`)
      onZapImported(scan)
    } catch (err) {
      setZapMsg(err instanceof Error ? err.message : 'Failed to parse ZAP JSON report.')
    } finally {
      setUploadingZap(false)
      e.target.value = ''
    }
  }

  return (
    <div className="space-y-6">
      {/* Three-State Appearance Control (Modern Web Guidance) */}
      <div className="sentinel-card p-5 space-y-3">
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
                onClick={() => handleSelectTheme(opt.id)}
                className="p-3 rounded-xl border flex items-center gap-2.5 text-xs font-semibold cursor-pointer"
                style={{
                  borderColor: active ? 'var(--accent-cyan)' : 'var(--border-subtle)',
                  background: active ? 'rgba(34, 211, 238, 0.12)' : 'var(--bg-surface-elevated)',
                }}
              >
                <Icon className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                {opt.label}
              </button>
            )
          })}
        </div>
      </div>

      {/* Database & Altare.gg Free Tier Connector */}
      <div className="sentinel-card p-5 space-y-4">
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-sm font-bold flex items-center gap-2">
              <Database className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              Database Backend &amp; Altare.gg Free-Tier Cloud Storage
            </h2>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Zero-config SQLite runs locally by default. Point <code>SENTINEL_DATABASE_URL</code> in <code>.env</code> to a PostgreSQL or MySQL instance hosted on Altare.gg&apos;s free tier (4–6 GB RAM / 10–15 GB storage) for persistent cloud storage!
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
            <Cloud className="w-3.5 h-3.5" /> Active: {health?.database.backend || 'sqlite'}
          </span>
        </div>

        <div className="sentinel-card-elevated p-3 text-xs font-mono text-[var(--text-secondary)]">
          Current URL: <span className="text-[var(--text-primary)]">{health?.database.masked_url}</span>
        </div>

        <div className="space-y-2">
          <label htmlFor="db-url-tester" className="block text-xs font-semibold">
            Test Remote / Altare.gg SQLAlchemy Connection String
          </label>
          <div className="flex gap-2 flex-wrap">
            <input
              id="db-url-tester"
              type="text"
              value={dbUrl}
              onChange={(e) => setDbUrl(e.target.value)}
              className="sentinel-input font-mono !text-xs flex-1 min-w-[260px]"
            />
            <button
              type="button"
              disabled={testingDb}
              onClick={handleTestDb}
              className="px-4 py-2 rounded-lg text-xs font-bold bg-cyan-500 text-slate-950 hover:brightness-110 cursor-pointer disabled:opacity-50"
            >
              {testingDb ? 'Testing...' : 'Test Connection'}
            </button>
          </div>
          {dbTestResult && (
            <div
              className={`rounded-lg p-3 text-xs flex items-center gap-2 ${
                dbTestResult.ok
                  ? 'bg-emerald-500/12 text-emerald-300 border border-emerald-500/30'
                  : 'bg-rose-500/12 text-rose-300 border border-rose-500/30'
              }`}
            >
              {dbTestResult.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0" />
              )}
              <span>{dbTestResult.message}</span>
            </div>
          )}
        </div>
      </div>

      {/* AI Triage Provider & OWASP ZAP Importer */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="sentinel-card p-5 space-y-3">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Cpu className="w-4 h-4 text-indigo-400" aria-hidden="true" />
            AI Triage Provider Status
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Active Engine: <code className="text-cyan-400">{health?.ai.active_provider}</code> (
            <code>{health?.ai.active_model}</code>). Add <code>GEMINI_API_KEY</code>,{' '}
            <code>OPENAI_API_KEY</code>, or <code>ANTHROPIC_API_KEY</code> to <code>.env</code> for live LLM triage; Sentinel automatically runs grounded deterministic triage offline when no key is set.
          </p>
          <div className="grid grid-cols-2 gap-2 text-xs">
            {Object.entries(health?.ai.configured_providers || {}).map(([name, ready]) => (
              <div
                key={name}
                className="sentinel-card-elevated p-2.5 flex items-center justify-between"
              >
                <span className="font-mono capitalize">{name.replace('_', ' ')}</span>
                <span className={ready ? 'text-emerald-400 font-semibold' : 'text-[var(--text-muted)]'}>
                  {ready ? 'Ready' : 'Key unset'}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="sentinel-card p-5 space-y-3">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Upload className="w-4 h-4 text-amber-400" aria-hidden="true" />
            OWASP ZAP Baseline Passive JSON Importer
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Upload any official OWASP ZAP Baseline JSON report (<code>zap-baseline.py -J report.json</code>) to normalize alerts into Sentinel&apos;s common schema, run grounded AI triage, and include in retest diffs.
          </p>
          <div className="text-[11px] font-mono text-[var(--text-muted)]">
            Adapter mode: {health?.zap_adapter.mode || 'json_import_and_native_passive_checks'}
          </div>
          <label className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold border border-amber-500/40 bg-amber-500/12 text-amber-300 hover:bg-amber-500/20 cursor-pointer">
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            {uploadingZap ? 'Importing ZAP JSON...' : 'Choose OWASP ZAP .json Report'}
            <input
              type="file"
              accept=".json,application/json"
              onChange={handleZapUpload}
              className="hidden"
            />
          </label>
          {zapMsg && <div className="text-xs text-cyan-300 font-mono">{zapMsg}</div>}
        </div>
      </div>
    </div>
  )
}
