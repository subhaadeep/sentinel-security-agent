import {
  Activity,
  BarChart3,
  Database,
  GitCompareArrows,
  LayoutDashboard,
  Network,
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
}

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard; desc: string }> = [
  { id: 'overview', label: 'Command Center', icon: LayoutDashboard, desc: 'Posture & telemetry' },
  { id: 'findings', label: 'Findings & Review', icon: ShieldAlert, desc: 'Triage & human approval' },
  { id: 'topology', label: 'Attack Surface', icon: Network, desc: 'Scope & redirect map' },
  { id: 'compliance', label: 'Compliance Matrix', icon: Scale, desc: 'OWASP / ISO / NIST' },
  { id: 'retest', label: 'Retest Diff Lab', icon: GitCompareArrows, desc: 'Before vs. After fixes' },
  { id: 'prompt-shield', label: 'Prompt Shield', icon: ShieldCheck, desc: 'Adversarial defense lab' },
  { id: 'evaluation', label: 'Evaluation Suite', icon: BarChart3, desc: 'Measured benchmarks' },
  { id: 'settings', label: 'Settings & DB', icon: Settings, desc: 'Altare DB / AI / ZAP' },
]

export function Sidebar({
  activeTab,
  onSelect,
  health,
  findingsCount,
  promptInjectionCount,
}: SidebarProps) {
  return (
    <aside
      className="w-64 shrink-0 border-r flex flex-col justify-between hidden lg:flex"
      style={{
        background: 'var(--bg-sidebar)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div>
        {/* Brand Header */}
        <div className="px-5 py-5 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 via-sky-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <Shield className="w-5 h-5 text-white" aria-hidden="true" />
            </div>
            <div>
              <div className="font-display font-extrabold text-base tracking-tight flex items-center gap-1.5">
                SENTINEL
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-400">
                  v{health?.version || '1.0'}
                </span>
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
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
                className="w-full text-left px-3.5 py-2.5 rounded-xl flex items-center gap-3 transition-all cursor-pointer"
                style={{
                  background: active ? 'rgba(34, 211, 238, 0.13)' : 'transparent',
                  color: active ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                  border: active ? '1px solid rgba(34, 211, 238, 0.3)' : '1px solid transparent',
                }}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <div className="text-[13px] font-semibold leading-tight truncate text-[var(--text-primary)]">
                    {item.label}
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] truncate">{item.desc}</div>
                </div>
                {item.id === 'findings' && findingsCount > 0 && (
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-400">
                    {findingsCount}
                  </span>
                )}
                {item.id === 'prompt-shield' && promptInjectionCount > 0 && (
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-400">
                    {promptInjectionCount}
                  </span>
                )}
              </button>
            )
          })}
        </nav>
      </div>

      {/* Live Engine Telemetry Footer */}
      <div className="p-4 border-t space-y-2.5" style={{ borderColor: 'var(--border-subtle)' }}>
        <div className="text-[10px] font-bold uppercase tracking-widest text-[var(--text-muted)]">
          Runtime Policy Status
        </div>
        <div className="sentinel-card-elevated p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
              <Activity className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              ScopeGuard
            </span>
            <span className="font-mono text-[11px] text-emerald-400 font-semibold">ARMED</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
              <Database className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              Storage
            </span>
            <span className="font-mono text-[11px] uppercase">
              {health?.database.connected ? health.database.backend : 'offline'}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)] shrink-0">AI Engine</span>
            <span className="font-mono text-[10px] truncate text-cyan-400">
              {health?.ai.active_provider || 'deterministic'}
            </span>
          </div>
        </div>
      </div>
    </aside>
  )
}
