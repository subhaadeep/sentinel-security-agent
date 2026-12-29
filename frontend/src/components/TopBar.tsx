import {
  ChevronDown,
  Download,
  FileCode2,
  FileJson,
  FileText,
  FlaskConical,
  Menu,
  Moon,
  Plus,
  Shield,
  Sun,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { NavTab, ScanListItem, ScanRun } from '../types'
import type { ExportFormat } from '../utils/clientExports'
import { getEffectiveTheme, getStoredTheme, toggleTwoStateTheme, type ThemeChoice } from '../utils/theme'

interface TopBarProps {
  activeTab: NavTab
  onSelectTab?: (tab: NavTab) => void
  mobileNavOpen?: boolean
  onOpenMobileNav?: () => void
  scans: ScanListItem[]
  selectedScan: ScanRun | null
  onSelectScan: (scanId: string) => void
  onExport: (format: ExportFormat) => void
  onOpenNewScan: () => void
  onLaunchDojo: (mode: 'vulnerable' | 'remediated', deepScan?: boolean) => void
  isScanning: boolean
  theme: ThemeChoice
  onThemeChange: (next: ThemeChoice) => void
}

const TAB_TITLES: Record<NavTab, string> = {
  overview: 'Command Center',
  findings: 'Findings & Human Review',
  'deep-intel': 'Deep Intelligence',
  topology: 'Attack Surface & Redirect Guard',
  compliance: 'OWASP / ISO 27001 / NIST CSF Matrix',
  retest: 'Retest Comparison Lab',
  'prompt-shield': 'Prompt-Injection Defense Shield',
  evaluation: 'Quantitative Benchmark Evaluation',
  settings: 'Settings, AI Providers & Database',
}

const MOBILE_TAB_TITLES: Record<NavTab, string> = {
  overview: 'Sentinel',
  findings: 'Findings',
  'deep-intel': 'Deep Intel',
  topology: 'Attack Surface',
  compliance: 'Compliance',
  retest: 'Retest Diff',
  'prompt-shield': 'Prompt Shield',
  evaluation: 'Evaluation',
  settings: 'Settings & DB',
}

const EXPORT_ITEMS: Array<{ id: ExportFormat; label: string; desc: string; icon: typeof FileText }> = [
  { id: 'html', label: 'HTML Report', desc: 'Executive browser view', icon: FileText },
  { id: 'json', label: 'JSON Export', desc: 'Full structured scan run', icon: FileJson },
  { id: 'sarif', label: 'SARIF 2.1.0', desc: 'CI/CD & GitHub Security', icon: FileCode2 },
  { id: 'md', label: 'Markdown (.md)', desc: 'Docs & PR summary', icon: FileText },
]

export function TopBar({
  activeTab,
  mobileNavOpen = false,
  onOpenMobileNav,
  scans,
  selectedScan,
  onSelectScan,
  onExport,
  onOpenNewScan,
  onLaunchDojo,
  isScanning,
  theme,
  onThemeChange,
}: TopBarProps) {
  const renderedTheme = getEffectiveTheme(theme)
  const [exportOpen, setExportOpen] = useState(false)
  const exportMenuRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!exportOpen) return
    const onPointerDown = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportOpen(false)
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [exportOpen])

  const handleQuickToggle = () => {
    const next = toggleTwoStateTheme()
    onThemeChange(next)
  }

  return (
    <header
      className="sticky top-0 z-20 px-3 sm:px-6 py-2.5 sm:py-3 border-b backdrop-blur-md flex flex-wrap items-center justify-between gap-2 sm:gap-3"
      style={{
        background: 'color-mix(in srgb, var(--bg-surface) 92%, transparent)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      {/* Left: Hamburger + Emblem + Title */}
      <div className="flex items-center gap-2 min-w-0 flex-1 sm:flex-initial">
        {onOpenMobileNav && (
          <button
            type="button"
            onClick={onOpenMobileNav}
            aria-label="Open navigation menu"
            aria-expanded={mobileNavOpen}
            className="lg:hidden min-w-[40px] min-h-[40px] rounded-xl border flex items-center justify-center text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] cursor-pointer shrink-0 transition-colors"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <Menu className="w-4.5 h-4.5" aria-hidden="true" />
          </button>
        )}

        {/* Compact brand emblem on mobile where Sidebar is hidden */}
        <div className="lg:hidden w-8 h-8 rounded-lg bg-gradient-to-br from-sky-500 via-cyan-500 to-indigo-600 flex items-center justify-center shrink-0 shadow-sm">
          <Shield className="w-4 h-4 text-white" aria-hidden="true" />
        </div>

        <div className="lg:hidden min-w-0 flex-1">
          <div className="text-sm font-display font-bold tracking-tight truncate text-[var(--text-primary)]">
            {MOBILE_TAB_TITLES[activeTab]}
          </div>
        </div>

        <div className="hidden lg:block min-w-0">
          <h1 className="text-[15px] font-display font-bold tracking-tight truncate text-[var(--text-primary)]">
            {TAB_TITLES[activeTab]}
          </h1>
          <p className="text-[11px] text-[var(--text-secondary)] truncate">
            Nyutron Labs Context • Passive &amp; Evidence-Grounded Workflow
          </p>
        </div>
      </div>

      {/* Right Actions + Responsive Scan Selector */}
      <div className="contents sm:flex sm:items-center sm:gap-2 sm:flex-wrap sm:justify-end">
        {/* Scan History Picker (full-width second row on < sm, inline on sm+) */}
        {scans.length > 0 && (
          <select
            aria-label="Select Assessment Run"
            value={selectedScan?.scan_id || ''}
            onChange={(e) => onSelectScan(e.target.value)}
            className="sentinel-input !py-1.5 !px-2.5 !text-xs font-mono w-full sm:w-auto sm:max-w-[240px] lg:max-w-[280px] order-last sm:order-none min-w-0"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.scan_id} ({s.grade} · {s.security_score})
              </option>
            ))}
          </select>
        )}

        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          {/* Responsive Export Dropdown Menu (all breakpoints: 320 / 390 / 768 / 1440) */}
          {selectedScan && (
            <div ref={exportMenuRef} className="relative">
              <button
                type="button"
                aria-haspopup="menu"
                aria-expanded={exportOpen}
                aria-controls="topbar-export-menu"
                aria-label="Export assessment report"
                onClick={() => setExportOpen((o) => !o)}
                className="min-h-[40px] sm:min-h-0 px-2.5 py-1.5 rounded-lg text-xs font-semibold border text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                style={{ borderColor: 'var(--border-subtle)' }}
              >
                <Download className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--accent-cyan)' }} aria-hidden="true" />
                <span className="hidden sm:inline">Export</span>
                <ChevronDown
                  className={`w-3.5 h-3.5 opacity-70 transition-transform ${exportOpen ? 'rotate-180' : ''}`}
                  aria-hidden="true"
                />
              </button>

              {exportOpen && (
                <div
                  id="topbar-export-menu"
                  role="menu"
                  aria-label="Export Assessment Reports"
                  className="fixed left-3 right-3 sm:absolute sm:left-auto sm:right-0 mt-2 sm:mt-1.5 sm:w-52 rounded-xl border p-1.5 shadow-xl z-40 animate-panel-in"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-strong)',
                  }}
                >
                  {EXPORT_ITEMS.map((item) => {
                    const Icon = item.icon
                    return (
                      <button
                        key={item.id}
                        role="menuitem"
                        type="button"
                        onClick={() => {
                          setExportOpen(false)
                          onExport(item.id)
                        }}
                        className="w-full text-left px-2.5 py-2.5 sm:py-2 rounded-lg hover:bg-[var(--bg-surface-hover)] flex items-center gap-2.5 cursor-pointer transition-colors"
                      >
                        <Icon
                          className="w-4 h-4 shrink-0"
                          style={{ color: 'var(--tone-cyan-text)' }}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-[var(--text-primary)] leading-tight">
                            {item.label}
                          </div>
                          <div className="text-[10.5px] text-[var(--text-secondary)] truncate">
                            {item.desc}
                          </div>
                        </div>
                      </button>
                    )
                  })}
                </div>
              )}
            </div>
          )}

          {/* 1-Click Local Lab Launcher */}
          <button
            type="button"
            disabled={isScanning}
            onClick={() => onLaunchDojo('vulnerable')}
            className="hidden sm:inline-flex px-3 py-1.5 rounded-lg text-xs font-semibold tone-amber hover:brightness-105 disabled:opacity-50 items-center gap-1.5 cursor-pointer transition-all"
            title="Run an instant safe assessment against Sentinel's built-in vulnerable local test app"
          >
            <FlaskConical className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Demo Lab</span>
          </button>

          {/* Full Scope Modal Button */}
          <button
            type="button"
            disabled={isScanning}
            onClick={onOpenNewScan}
            aria-label="New authorized scan"
            className="btn-primary-sentinel min-h-[40px] sm:min-h-0 px-2.5 sm:px-3.5 py-1.5 rounded-lg text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-4 h-4 sm:w-3.5 sm:h-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden sm:inline">New Authorized Scan</span>
            <span className="sm:hidden">New</span>
          </button>

          {/* Accessible 2-state Theme Switcher */}
          <button
            type="button"
            onClick={handleQuickToggle}
            aria-label={
              renderedTheme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
            }
            title={`Current: ${getStoredTheme()} (${renderedTheme}). Click to toggle.`}
            className="min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 p-2 rounded-lg border text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] flex items-center justify-center cursor-pointer transition-colors"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            {renderedTheme === 'dark' ? (
              <Sun className="w-4 h-4" style={{ color: 'var(--tone-amber-text)' }} aria-hidden="true" />
            ) : (
              <Moon className="w-4 h-4" style={{ color: 'var(--tone-indigo-text)' }} aria-hidden="true" />
            )}
          </button>
        </div>
      </div>
    </header>
  )
}
