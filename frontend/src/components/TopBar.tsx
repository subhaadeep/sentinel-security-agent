import { Download, FlaskConical, Moon, Plus, ShieldCheck, Sun } from 'lucide-react'
import type { NavTab, ScanListItem, ScanRun } from '../types'
import { getEffectiveTheme, getStoredTheme, toggleTwoStateTheme, type ThemeChoice } from '../utils/theme'

interface TopBarProps {
  activeTab: NavTab
  onSelectTab: (tab: NavTab) => void
  scans: ScanListItem[]
  selectedScan: ScanRun | null
  onSelectScan: (scanId: string) => void
  onOpenNewScan: () => void
  onLaunchDojo: (mode: 'vulnerable' | 'remediated') => void
  isScanning: boolean
  theme: ThemeChoice
  onThemeChange: (next: ThemeChoice) => void
}

const TAB_TITLES: Record<NavTab, string> = {
  overview: 'Command Center',
  findings: 'Findings & Human Review',
  topology: 'Attack Surface & Redirect Guard',
  compliance: 'OWASP / ISO 27001 / NIST CSF Matrix',
  retest: 'Retest Comparison Lab',
  'prompt-shield': 'Prompt-Injection Defense Shield',
  evaluation: 'Quantitative Benchmark Evaluation',
  settings: 'Settings, AI Providers & Altare DB',
}

export function TopBar({
  activeTab,
  onSelectTab,
  scans,
  selectedScan,
  onSelectScan,
  onOpenNewScan,
  onLaunchDojo,
  isScanning,
  theme,
  onThemeChange,
}: TopBarProps) {
  const renderedTheme = getEffectiveTheme(theme)

  const handleQuickToggle = () => {
    const next = toggleTwoStateTheme()
    onThemeChange(next)
  }

  return (
    <header
      className="sticky top-0 z-20 px-4 sm:px-6 py-3.5 border-b backdrop-blur-md flex items-center justify-between gap-3 flex-wrap"
      style={{
        background: 'color-mix(in srgb, var(--bg-surface) 88%, transparent)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div className="flex items-center gap-3 min-w-0">
        <div className="lg:hidden">
          <select
            aria-label="Navigate Workspace"
            value={activeTab}
            onChange={(e) => onSelectTab(e.target.value as NavTab)}
            className="sentinel-input !py-1.5 !text-xs !w-auto"
          >
            {Object.entries(TAB_TITLES).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <div className="hidden lg:block min-w-0">
          <h1 className="text-base font-bold tracking-tight truncate">{TAB_TITLES[activeTab]}</h1>
          <p className="text-[11px] text-[var(--text-secondary)] truncate">
            Nyutron Labs Context • Passive &amp; Evidence-Grounded Workflow
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2 flex-wrap">
        {/* Scan History Picker */}
        {scans.length > 0 && (
          <select
            aria-label="Select Assessment Run"
            value={selectedScan?.scan_id || ''}
            onChange={(e) => onSelectScan(e.target.value)}
            className="sentinel-input !py-1.5 !px-3 !text-xs !w-auto max-w-[240px] font-mono"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.scan_id} ({s.grade} · {s.security_score})
              </option>
            ))}
          </select>
        )}

        {/* Quick Export Dropdown / Links */}
        {selectedScan && (
          <div className="hidden xl:flex items-center gap-1">
            <a
              href={`/api/scans/${encodeURIComponent(selectedScan.scan_id)}/export/html`}
              target="_blank"
              rel="noreferrer"
              className="px-2.5 py-1.5 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)] inline-flex items-center gap-1.5"
              style={{ borderColor: 'var(--border-subtle)' }}
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              HTML Report
            </a>
            <a
              href={`/api/scans/${encodeURIComponent(selectedScan.scan_id)}/export/json`}
              download
              className="px-2.5 py-1.5 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)]"
              style={{ borderColor: 'var(--border-subtle)' }}
            >
              JSON
            </a>
            <a
              href={`/api/scans/${encodeURIComponent(selectedScan.scan_id)}/export/sarif`}
              download
              className="px-2.5 py-1.5 rounded-lg text-xs font-semibold border hover:bg-[var(--bg-surface-hover)]"
              style={{ borderColor: 'var(--border-subtle)' }}
            >
              SARIF
            </a>
          </div>
        )}

        {/* 1-Click Local Lab Launcher */}
        <button
          type="button"
          disabled={isScanning}
          onClick={() => onLaunchDojo('vulnerable')}
          className="px-3 py-1.5 rounded-lg text-xs font-semibold border border-amber-500/35 bg-amber-500/10 text-amber-400 hover:bg-amber-500/20 disabled:opacity-50 inline-flex items-center gap-1.5 cursor-pointer"
          title="Run an instant safe assessment against Sentinel's built-in vulnerable local test app"
        >
          <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
          Demo Lab
        </button>

        {/* New Authorized Scan Button */}
        <button
          type="button"
          disabled={isScanning}
          onClick={onOpenNewScan}
          className="px-3.5 py-1.5 rounded-lg text-xs font-bold bg-gradient-to-r from-cyan-500 to-sky-500 text-slate-950 hover:brightness-110 disabled:opacity-50 inline-flex items-center gap-1.5 shadow-md shadow-cyan-500/20 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" aria-hidden="true" />
          New Authorized Scan
        </button>

        {/* Accessible 2-state Theme Switcher */}
        <button
          type="button"
          onClick={handleQuickToggle}
          aria-label={
            renderedTheme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
          }
          title={`Current: ${getStoredTheme()} (${renderedTheme}). Click to toggle.`}
          className="p-2 rounded-lg border hover:bg-[var(--bg-surface-hover)] cursor-pointer"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          {renderedTheme === 'dark' ? (
            <Sun className="w-4 h-4 text-amber-300" aria-hidden="true" />
          ) : (
            <Moon className="w-4 h-4 text-indigo-600" aria-hidden="true" />
          )}
        </button>
      </div>
    </header>
  )
}
