import {
  Activity,
  BarChart3,
  Database,
  GitCompareArrows,
  LayoutDashboard,
  Network,
  Radar,
  Scale,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import type { HealthResponse, NavTab } from '../types'

interface SidebarProps {
  activeTab: NavTab
  onSelect: (tab: NavTab) => void
  health: HealthResponse | null
  findingsCount: number
  promptInjectionCount: number
  deepIntelCount: number
}

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard; desc: string }> = [
  { id: 'overview', label: 'Command Center', icon: LayoutDashboard, desc: 'Posture & scorecard' },
  { id: 'findings', label: 'Findings & Review', icon: ShieldAlert, desc: 'Grouped triage & review' },
  { id: 'deep-intel', label: 'Deep Intelligence', icon: Radar, desc: 'Stack, TLS, API & JS intel' },
  { id: 'topology', label: 'Attack Surface', icon: Network, desc: 'Scope & redirect map' },
  { id: 'compliance', label: 'Compliance Matrix', icon: Scale, desc: 'OWASP / ISO / NIST' },
  { id: 'retest', label: 'Retest Diff Lab', icon: GitCompareArrows, desc: 'Before vs. After fixes' },
  { id: 'prompt-shield', label: 'Prompt Shield', icon: ShieldCheck, desc: 'Adversarial defense lab' },
  { id: 'evaluation', label: 'Evaluation Suite', icon: BarChart3, desc: 'Measured benchmarks' },
  { id: 'settings', label: 'Settings & DB', icon: Settings, desc: 'Database / AI / ZAP' },
]

export function Sidebar({
  activeTab,
  onSelect,
  health,
  findingsCount,
  promptInjectionCount,
  deepIntelCount,
}: SidebarProps) {
  return (
    <aside
      className="w-64 shrink-0 border-r flex-col justify-between hidden lg:flex sticky top-0 h-screen"
      style={{
        background: 'var(--bg-sidebar)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div className="flex flex-col min-h-0 flex-1 overflow-y-auto">
        {/* Brand Header */}
        <div className="px-5 py-4.5 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-sky-500 via-cyan-500 to-indigo-600 flex items-center justify-center shadow-md shadow-sky-500/20 shrink-0">
              <Shield className="w-5 h-5 text-white" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="font-display font-extrabold text-[15px] tracking-tight flex items-center gap-1.5">
                SENTINEL
                <span className="text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded tone-cyan">
                  v{health?.version || '1.0'}
                </span>
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] truncate">
                AI Website Security Agent
              </div>
            </div>
          </div>
        </div>

        {/* Navigation Links */}
        <nav aria-label="Primary Workspace" className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = activeTab === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full text-left px-3 py-2.5 rounded-xl flex items-center gap-3 transition-all cursor-pointer border ${
                  active
                    ? 'tone-cyan shadow-xs'
                    : 'border-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon
                  className="w-4 h-4 shrink-0"
                  style={{ color: active ? 'var(--tone-cyan-text)' : undefined }}
                  aria-hidden="true"
                />
                <div className="min-w-0 flex-1">
                  <div className="text-[13px] font-semibold leading-tight truncate text-[var(--text-primary)]">
                    {item.label}
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] truncate mt-0.5">
                    {item.desc}
                  </div>
                </div>
                {item.id === 'findings' && findingsCount > 0 && (
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-amber">
                    {findingsCount}
                  </span>
                )}
                {item.id === 'deep-intel' && deepIntelCount > 0 && (
                  <span
                    className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-indigo"
                    title={`${deepIntelCount} scan engine${deepIntelCount === 1 ? '' : 's'} executed`}
                    aria-label={`${deepIntelCount} scan engines executed`}
                  >
                    {deepIntelCount}/8
                  </span>
                )}
                {item.id === 'prompt-shield' && promptInjectionCount > 0 && (
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-rose">
                    {promptInjectionCount}
                  </span>
                )}
              </button>
            )
          })}
        </nav>
      </div>

      {/* Live Engine Telemetry Footer */}
      <div className="p-3.5 border-t space-y-2 shrink-0" style={{ borderColor: 'var(--border-subtle)' }}>
        <div className="text-[10px] font-bold uppercase tracking-widest text-[var(--text-muted)] px-1">
          Runtime Policy Status
        </div>
        <div className="sentinel-card-elevated p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
              <Activity className="w-3.5 h-3.5" style={{ color: 'var(--tone-emerald-text)' }} aria-hidden="true" />
              ScopeGuard
            </span>
            <span
              className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded tone-emerald"
            >
              ARMED
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
              <Database className="w-3.5 h-3.5" style={{ color: 'var(--tone-cyan-text)' }} aria-hidden="true" />
              Storage
            </span>
            <span className="font-mono text-[11px] uppercase font-semibold text-[var(--text-primary)]">
              {health?.database.connected ? health.database.backend : 'offline'}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)] shrink-0">AI Engine</span>
            <span
              className="font-mono text-[10px] font-semibold truncate"
              style={{ color: 'var(--tone-cyan-text)' }}
            >
              {health?.ai.active_provider || 'deterministic'}
            </span>
          </div>
        </div>
      </div>
    </aside>
  )
}
