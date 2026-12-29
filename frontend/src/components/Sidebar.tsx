import {
  Activity,
  BarChart3,
  Database,
  GitCompareArrows,
  LayoutDashboard,
  Menu,
  Network,
  Radar,
  Scale,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import { useEffect } from 'react'
import type { HealthResponse, NavTab } from '../types'

interface SidebarProps {
  activeTab: NavTab
  onSelect: (tab: NavTab) => void
  health: HealthResponse | null
  findingsCount: number
  promptInjectionCount: number
  deepIntelCount: number
  mobileOpen?: boolean
  onCloseMobile?: () => void
}

interface MobileBottomNavProps {
  activeTab: NavTab
  onSelect: (tab: NavTab) => void
  onOpenMenu: () => void
  findingsCount: number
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

function SidebarContent({
  activeTab,
  onSelect,
  health,
  findingsCount,
  promptInjectionCount,
  deepIntelCount,
  onCloseMobile,
  isDrawer,
}: {
  activeTab: NavTab
  onSelect: (tab: NavTab) => void
  health: HealthResponse | null
  findingsCount: number
  promptInjectionCount: number
  deepIntelCount: number
  onCloseMobile?: () => void
  isDrawer?: boolean
}) {
  return (
    <>
      <div className="flex flex-col min-h-0 flex-1 overflow-y-auto">
        {/* Brand Header */}
        <div
          className="px-4 sm:px-5 py-4 border-b flex items-center justify-between gap-2"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-3 min-w-0">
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

          {isDrawer && onCloseMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
              className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] cursor-pointer shrink-0"
            >
              <X className="w-5 h-5" aria-hidden="true" />
            </button>
          )}
        </div>

        {/* Navigation Links */}
        <nav aria-label={isDrawer ? 'Mobile Navigation' : 'Primary Workspace'} className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = activeTab === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelect(item.id)
                  if (isDrawer && onCloseMobile) onCloseMobile()
                }}
                aria-current={active ? 'page' : undefined}
                className={`w-full text-left px-3 py-2.5 min-h-[44px] rounded-xl flex items-center gap-3 transition-all cursor-pointer border ${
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
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-amber shrink-0">
                    {findingsCount}
                  </span>
                )}
                {item.id === 'deep-intel' && deepIntelCount > 0 && (
                  <span
                    className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-indigo shrink-0"
                    title={`${deepIntelCount} scan engine${deepIntelCount === 1 ? '' : 's'} executed`}
                    aria-label={`${deepIntelCount} scan engines executed`}
                  >
                    {deepIntelCount}/8
                  </span>
                )}
                {item.id === 'prompt-shield' && promptInjectionCount > 0 && (
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-rose shrink-0">
                    {promptInjectionCount}
                  </span>
                )}
              </button>
            )
          })}
        </nav>
      </div>

      {/* Live Engine Telemetry Footer */}
      <div
        className={`p-3.5 border-t space-y-2 shrink-0 ${isDrawer ? 'pb-safe' : ''}`}
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div className="text-[10px] font-bold uppercase tracking-widest text-[var(--text-muted)] px-1">
          Runtime Policy Status
        </div>
        <div className="sentinel-card-elevated p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
              <Activity className="w-3.5 h-3.5" style={{ color: 'var(--tone-emerald-text)' }} aria-hidden="true" />
              ScopeGuard
            </span>
            <span className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded tone-emerald">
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
    </>
  )
}

export function Sidebar({
  activeTab,
  onSelect,
  health,
  findingsCount,
  promptInjectionCount,
  deepIntelCount,
  mobileOpen = false,
  onCloseMobile,
}: SidebarProps) {
  useEffect(() => {
    if (!mobileOpen) return
    const prevOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && onCloseMobile) onCloseMobile()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => {
      document.body.style.overflow = prevOverflow
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [mobileOpen, onCloseMobile])

  return (
    <>
      {/* Desktop Sticky Sidebar */}
      <aside
        className="w-64 shrink-0 border-r flex-col justify-between hidden lg:flex sticky top-0 h-screen"
        style={{
          background: 'var(--bg-sidebar)',
          borderColor: 'var(--border-subtle)',
        }}
      >
        <SidebarContent
          activeTab={activeTab}
          onSelect={onSelect}
          health={health}
          findingsCount={findingsCount}
          promptInjectionCount={promptInjectionCount}
          deepIntelCount={deepIntelCount}
        />
      </aside>

      {/* Mobile & Tablet Slide-Over Drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 lg:hidden flex"
          role="dialog"
          aria-modal="true"
          aria-label="Sentinel Navigation Drawer"
        >
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside
            className="relative z-10 w-[min(86vw,310px)] h-[100dvh] flex flex-col justify-between shadow-2xl border-r animate-panel-in"
            style={{
              background: 'var(--bg-sidebar)',
              borderColor: 'var(--border-subtle)',
            }}
          >
            <SidebarContent
              activeTab={activeTab}
              onSelect={onSelect}
              health={health}
              findingsCount={findingsCount}
              promptInjectionCount={promptInjectionCount}
              deepIntelCount={deepIntelCount}
              onCloseMobile={onCloseMobile}
              isDrawer
            />
          </aside>
        </div>
      )}
    </>
  )
}

export function MobileBottomNav({
  activeTab,
  onSelect,
  onOpenMenu,
  findingsCount,
  deepIntelCount,
}: MobileBottomNavProps) {
  const items: Array<{ id: NavTab | 'menu'; label: string; icon: typeof LayoutDashboard; badge?: string | number; badgeTone?: string }> = [
    { id: 'overview', label: 'Home', icon: LayoutDashboard },
    {
      id: 'findings',
      label: 'Findings',
      icon: ShieldAlert,
      badge: findingsCount > 0 ? (findingsCount > 99 ? '99+' : findingsCount) : undefined,
      badgeTone: 'tone-amber',
    },
    {
      id: 'deep-intel',
      label: 'Deep',
      icon: Radar,
      badge: deepIntelCount > 0 ? `${deepIntelCount}` : undefined,
      badgeTone: 'tone-indigo',
    },
    { id: 'retest', label: 'Retest', icon: GitCompareArrows },
    { id: 'menu', label: 'Menu', icon: Menu },
  ]

  return (
    <nav
      aria-label="Quick Mobile Navigation"
      className="lg:hidden fixed bottom-0 inset-x-0 z-30 border-t backdrop-blur-md pb-safe"
      style={{
        background: 'color-mix(in srgb, var(--bg-surface) 94%, transparent)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div className="grid grid-cols-5">
        {items.map((item) => {
          const Icon = item.icon
          const isMenu = item.id === 'menu'
          const active = !isMenu && activeTab === item.id
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => (isMenu ? onOpenMenu() : onSelect(item.id as NavTab))}
              aria-current={active ? 'page' : undefined}
              className={`relative min-h-[54px] flex flex-col items-center justify-center gap-0.5 px-1 text-[10.5px] font-semibold transition-colors cursor-pointer ${
                active ? '' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
              style={{ color: active ? 'var(--tone-cyan-text)' : undefined }}
            >
              {active && (
                <span
                  className="absolute top-0 inset-x-3 h-0.5 rounded-full"
                  style={{ background: 'var(--accent-cyan)' }}
                  aria-hidden="true"
                />
              )}
              <span className="relative inline-flex items-center justify-center">
                <Icon className="w-4.5 h-4.5" aria-hidden="true" />
                {item.badge !== undefined && (
                  <span
                    className={`absolute -top-1.5 -right-3 text-[9px] font-mono font-bold leading-none px-1 py-0.5 rounded-full ${item.badgeTone || 'tone-cyan'}`}
                  >
                    {item.badge}
                  </span>
                )}
              </span>
              <span className="truncate max-w-full">{item.label}</span>
            </button>
          )
        })}
      </div>
    </nav>
  )
}
