import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Layers,
  List,
  Search,
  Sparkles,
} from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import type { Finding, ReviewStatus, Severity } from '../types'
import { SeverityBadge, StatusPill } from './SeverityBadge'

const SEV_WEIGHT: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
}

type SortField = 'finding_id' | 'severity' | 'confidence' | 'check_id' | 'status'
type ScopeTab = 'actionable' | 'info' | 'all'
type ViewMode = 'grouped' | 'flat'

interface GroupedFinding {
  groupKey: string
  representative: Finding
  items: Finding[]
  affectedCount: number
  uniqueAssets: number
  verifiedCount: number
  aiCount: number
  reviewedCount: number
}

interface FindingsTableProps {
  findings: Finding[]
  onInspect: (finding: Finding) => void
}

export function FindingsTable({ findings, onInspect }: FindingsTableProps) {
  const hasActionable = useMemo(
    () => findings.some((f) => f.severity !== 'info'),
    [findings],
  )

  const [scopeTab, setScopeTab] = useState<ScopeTab>(hasActionable ? 'actionable' : 'all')
  const [viewMode, setViewMode] = useState<ViewMode>('grouped')
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set())
  const [search, setSearch] = useState('')
  const [sevFilter, setSevFilter] = useState<string>('all')
  const [statusFilter, setStatusFilter] = useState<string>('all')
  const [sortField, setSortField] = useState<SortField>('severity')
  const [sortDir, setSortDir] = useState<'ascending' | 'descending'>('descending')
  const [announcement, setAnnouncement] = useState('')

  const collator = useMemo(
    () => new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' }),
    [],
  )

  const actionableCount = useMemo(
    () => findings.filter((f) => f.severity !== 'info').length,
    [findings],
  )
  const infoCount = useMemo(
    () => findings.filter((f) => f.severity === 'info').length,
    [findings],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    const base = findings.filter((f) => {
      if (scopeTab === 'actionable' && f.severity === 'info') return false
      if (scopeTab === 'info' && f.severity !== 'info') return false
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false
      if (statusFilter !== 'all' && f.status !== statusFilter) return false
      if (q) {
        const hay = `${f.finding_id} ${f.check_id} ${f.title} ${f.asset} ${f.compliance.owasp_top10_2025} ${f.compliance.cwe_id}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })

    const factor = sortDir === 'ascending' ? 1 : -1
    return [...base].sort((a, b) => {
      switch (sortField) {
        case 'severity':
          return factor * (SEV_WEIGHT[a.severity] - SEV_WEIGHT[b.severity])
        case 'confidence':
          return factor * (a.confidence - b.confidence)
        case 'finding_id':
          return factor * collator.compare(a.finding_id, b.finding_id)
        case 'check_id':
          return factor * collator.compare(a.check_id, b.check_id)
        case 'status':
          return factor * collator.compare(a.status, b.status)
      }
    })
  }, [findings, scopeTab, search, sevFilter, statusFilter, sortField, sortDir, collator])

  const grouped = useMemo<GroupedFinding[]>(() => {
    const map = new Map<string, Finding[]>()
    for (const f of filtered) {
      const key = `${f.check_id}::${f.severity}`
      const bucket = map.get(key)
      if (bucket) bucket.push(f)
      else map.set(key, [f])
    }

    const groups: GroupedFinding[] = []
    for (const [groupKey, items] of map.entries()) {
      const rep = items.reduce((best, cur) =>
        cur.confidence > best.confidence ? cur : best,
      )
      const uniqueAssets = new Set(items.map((x) => x.asset)).size
      const aiCount = items.filter((x) => x.ai_triage !== null).length
      const verifiedCount = items.filter((x) => x.ai_triage?.grounding_verified).length
      const reviewedCount = items.filter((x) => x.status !== 'needs_review').length
      groups.push({
        groupKey,
        representative: rep,
        items,
        affectedCount: items.length,
        uniqueAssets,
        verifiedCount,
        aiCount,
        reviewedCount,
      })
    }

    const factor = sortDir === 'ascending' ? 1 : -1
    return groups.sort((a, b) => {
      switch (sortField) {
        case 'severity': {
          const diff = SEV_WEIGHT[a.representative.severity] - SEV_WEIGHT[b.representative.severity]
          if (diff !== 0) return factor * diff
          return b.affectedCount - a.affectedCount
        }
        case 'confidence':
          return factor * (a.representative.confidence - b.representative.confidence)
        case 'finding_id':
          return factor * collator.compare(a.representative.finding_id, b.representative.finding_id)
        case 'check_id':
          return factor * collator.compare(a.representative.check_id, b.representative.check_id)
        case 'status':
          return factor * collator.compare(a.representative.status, b.representative.status)
      }
    })
  }, [filtered, sortField, sortDir, collator])

  const rowCountLabel =
    viewMode === 'grouped'
      ? `${grouped.length} unique checks across ${filtered.length} instances`
      : `${filtered.length} flat instances`

  const handleSort = (field: SortField, label: string) => {
    const nextDir: 'ascending' | 'descending' =
      sortField === field && sortDir === 'ascending' ? 'descending' : 'ascending'
    setSortField(field)
    setSortDir(nextDir)
    setAnnouncement(`Sorted findings by ${label}, ${nextDir}, showing ${rowCountLabel}`)
  }

  const handleTabChange = (tab: ScopeTab) => {
    setScopeTab(tab)
    if (tab === 'actionable' && sevFilter === 'info') setSevFilter('all')
    if (tab === 'info' && sevFilter !== 'all' && sevFilter !== 'info') setSevFilter('all')
    setAnnouncement(`Switched filter tab to ${tab}`)
  }

  const handleSevChip = (sev: string) => {
    setSevFilter(sev)
    if (sev === 'info' && scopeTab === 'actionable') setScopeTab('all')
    if (sev !== 'all' && sev !== 'info' && scopeTab === 'info') setScopeTab('actionable')
  }

  const toggleGroupExpand = (groupKey: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev)
      if (next.has(groupKey)) next.delete(groupKey)
      else next.add(groupKey)
      return next
    })
  }

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="w-3.5 h-3.5 opacity-45" aria-hidden="true" />
    }
    return sortDir === 'ascending' ? (
      <ArrowUp className="w-3.5 h-3.5" style={{ color: 'var(--accent-cyan)' }} aria-hidden="true" />
    ) : (
      <ArrowDown className="w-3.5 h-3.5" style={{ color: 'var(--accent-cyan)' }} aria-hidden="true" />
    )
  }

  const sevChips =
    scopeTab === 'actionable'
      ? (['all', 'critical', 'high', 'medium', 'low'] as const)
      : scopeTab === 'info'
        ? (['all', 'info'] as const)
        : (['all', 'critical', 'high', 'medium', 'low', 'info'] as const)

  return (
    <div className="sentinel-card p-3.5 sm:p-5 space-y-4 animate-panel-in">
      {/* Top Toolbar: Actionable / Info / All Segmented Tabs + Grouped vs All Instances Toggle */}
      <div className="flex items-center justify-between gap-3 flex-wrap pb-3 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
        <div
          role="tablist"
          aria-label="Finding Category Tabs"
          className="inline-flex items-center p-1 rounded-xl bg-[var(--bg-surface-elevated)] border max-w-full overflow-x-auto no-scrollbar"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          {(
            [
              { id: 'actionable' as const, label: 'Actionable Issues', count: actionableCount },
              { id: 'info' as const, label: 'Informational Hints', count: infoCount },
              { id: 'all' as const, label: 'All', count: findings.length },
            ]
          ).map((tab, idx, arr) => {
            const active = scopeTab === tab.id
            return (
              <button
                key={tab.id}
                id={`findings-tab-${tab.id}`}
                role="tab"
                type="button"
                aria-selected={active}
                aria-controls="findings-tabpanel"
                tabIndex={active ? 0 : -1}
                onClick={() => handleTabChange(tab.id)}
                onKeyDown={(e) => {
                  let targetIdx: number | null = null
                  if (e.key === 'ArrowRight') targetIdx = (idx + 1) % arr.length
                  else if (e.key === 'ArrowLeft') targetIdx = (idx - 1 + arr.length) % arr.length
                  else if (e.key === 'Home') targetIdx = 0
                  else if (e.key === 'End') targetIdx = arr.length - 1
                  if (targetIdx !== null) {
                    e.preventDefault()
                    const nextTab = arr[targetIdx]
                    handleTabChange(nextTab.id)
                    document.getElementById(`findings-tab-${nextTab.id}`)?.focus()
                  }
                }}
                className={`px-2.5 sm:px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 transition-all cursor-pointer whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm border border-[var(--border-subtle)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-transparent'
                }`}
              >
                <span>{tab.label}</span>
                <span
                  className={`font-mono text-[10px] px-1.5 py-0.5 rounded-full ${
                    active ? 'tone-cyan' : 'tone-slate'
                  }`}
                >
                  {tab.count}
                </span>
              </button>
            )
          })}
        </div>

        {/* Grouped vs Flat Toggle */}
        <div className="flex items-center gap-2 flex-wrap">
          <div
            role="group"
            aria-label="Table Grouping Mode"
            className="inline-flex items-center p-1 rounded-xl bg-[var(--bg-surface-elevated)] border"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <button
              type="button"
              aria-pressed={viewMode === 'grouped'}
              onClick={() => {
                setViewMode('grouped')
                setAnnouncement(`Switched to Grouped by Check view, ${grouped.length} unique checks`)
              }}
              className={`px-2.5 py-1 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-all ${
                viewMode === 'grouped'
                  ? 'tone-cyan shadow-sm'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-transparent'
              }`}
            >
              <Layers className="w-3.5 h-3.5" aria-hidden="true" />
              Grouped by Check
            </button>
            <button
              type="button"
              aria-pressed={viewMode === 'flat'}
              onClick={() => {
                setViewMode('flat')
                setAnnouncement(`Switched to All Instances view, ${filtered.length} rows`)
              }}
              className={`px-2.5 py-1 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-all ${
                viewMode === 'flat'
                  ? 'tone-cyan shadow-sm'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-transparent'
              }`}
            >
              <List className="w-3.5 h-3.5" aria-hidden="true" />
              All Instances
            </button>
          </div>
        </div>
      </div>

      {/* Filter Row: Search + Severity Chips + Status Select */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="relative flex-1 w-full sm:min-w-[220px] sm:max-w-md">
          <Search
            className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Filter findings by ID, title, asset, or OWASP category"
            placeholder="Search findings, check ID, asset, OWASP, CWE..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="sentinel-input !pl-9 !py-2 !text-xs"
          />
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-2 sm:flex-wrap">
          <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar sm:flex-wrap sm:overflow-visible pb-0.5 sm:pb-0">
            {sevChips.map((sev) => (
              <button
                key={sev}
                type="button"
                aria-pressed={sevFilter === sev}
                onClick={() => handleSevChip(sev)}
                className={`px-2.5 py-1.5 sm:py-1 rounded-full text-xs font-semibold capitalize transition-all cursor-pointer shrink-0 ${
                  sevFilter === sev
                    ? 'tone-cyan'
                    : 'text-[var(--text-secondary)] bg-[var(--bg-surface-elevated)] border border-[var(--border-subtle)] hover:text-[var(--text-primary)]'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter by review status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="sentinel-input !py-1.5 !px-2.5 !text-xs w-full sm:!w-auto"
          >
            <option value="all">All Statuses</option>
            {(
              ['needs_review', 'confirmed', 'false_positive', 'accepted_risk', 'remediated'] as ReviewStatus[]
            ).map((st) => (
              <option key={st} value={st}>
                {st.replace('_', ' ')}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Subtle summary line */}
      <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
        <span>
          Showing <strong className="text-[var(--text-primary)]">{rowCountLabel}</strong>
        </span>
        {viewMode === 'grouped' && grouped.some((g) => g.affectedCount > 1) && (
          <button
            type="button"
            onClick={() => {
              const multi = grouped.filter((g) => g.affectedCount > 1).map((g) => g.groupKey)
              if (expandedGroups.size >= multi.length) {
                setExpandedGroups(new Set())
              } else {
                setExpandedGroups(new Set(multi))
              }
            }}
            className="font-semibold hover:underline cursor-pointer"
            style={{ color: 'var(--tone-cyan-text)' }}
          >
            {expandedGroups.size > 0 ? 'Collapse expanded groups' : 'Expand all affected pages'}
          </button>
        )}
      </div>

      {/* Screen-reader live announcement for sort & filter actions */}
      <div role="status" aria-live="polite" className="visually-hidden">
        {announcement}
      </div>

      <div
        id="findings-tabpanel"
        role="tabpanel"
        aria-labelledby={`findings-tab-${scopeTab}`}
        tabIndex={0}
      >
        {/* Mobile & Small Tablet Card View */}
        <div className="md:hidden space-y-2.5">
          {filtered.length === 0 ? (
            <div className="sentinel-card-elevated p-6 text-center text-xs text-[var(--text-secondary)] space-y-2">
              {scopeTab === 'actionable' && infoCount > 0 ? (
                <>
                  <p>No actionable security issues match the active filters.</p>
                  <button
                    type="button"
                    onClick={() => handleTabChange('info')}
                    className="font-semibold hover:underline cursor-pointer"
                    style={{ color: 'var(--tone-cyan-text)' }}
                  >
                    View {infoCount} informational hints →
                  </button>
                </>
              ) : (
                <p>No findings match the active filter criteria.</p>
              )}
            </div>
          ) : viewMode === 'grouped' ? (
            grouped.map((g) => {
              const f = g.representative
              const isExpanded = expandedGroups.has(g.groupKey)
              const isMulti = g.affectedCount > 1
              return (
                <div
                  key={g.groupKey}
                  className="sentinel-card-elevated p-3.5 space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <SeverityBadge severity={f.severity} />
                      <code
                        className="text-[11px] font-mono font-bold"
                        style={{ color: 'var(--tone-cyan-text)' }}
                      >
                        {f.finding_id}
                      </code>
                      <code className="text-[11px] font-mono px-1.5 py-0.5 rounded tone-slate">
                        {f.check_id}
                      </code>
                    </div>
                    <StatusPill status={f.status} />
                  </div>

                  <button
                    type="button"
                    onClick={() => onInspect(f)}
                    className="w-full text-left space-y-1 cursor-pointer"
                  >
                    <div className="text-[13px] font-semibold leading-snug text-[var(--text-primary)]">
                      {f.title}
                    </div>
                    {!isMulti && (
                      <div className="text-[11px] font-mono text-[var(--text-secondary)] break-all">
                        {f.asset}
                      </div>
                    )}
                    <div className="text-[10.5px] text-[var(--text-muted)]">
                      {f.compliance.owasp_top10_2025} • {f.compliance.cwe_id}
                    </div>
                  </button>

                  <div className="flex items-center justify-between gap-2 flex-wrap pt-1 border-t" style={{ borderColor: 'var(--border-subtle)' }}>
                    <div className="flex items-center gap-2 text-[11px] flex-wrap">
                      <span className="font-mono font-semibold text-[var(--text-primary)]">
                        {Math.round(f.confidence * 100)}%
                      </span>
                      {g.aiCount > 0 ? (
                        <span
                          className="inline-flex items-center gap-1 font-semibold"
                          style={{
                            color:
                              g.verifiedCount === g.aiCount
                                ? 'var(--tone-emerald-text)'
                                : 'var(--tone-amber-text)',
                          }}
                        >
                          {g.verifiedCount === g.aiCount ? (
                            <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                          ) : (
                            <Sparkles className="w-3 h-3" aria-hidden="true" />
                          )}
                          {g.verifiedCount === g.aiCount ? 'AI Verified' : `${g.verifiedCount}/${g.aiCount} AI`}
                        </span>
                      ) : (
                        <span className="text-[var(--text-muted)]">Rules Only</span>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5">
                      {isMulti && (
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          onClick={() => toggleGroupExpand(g.groupKey)}
                          className="px-2.5 py-1.5 rounded-lg text-[11px] font-semibold tone-cyan inline-flex items-center gap-1 cursor-pointer"
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-3 h-3" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="w-3 h-3" aria-hidden="true" />
                          )}
                          {g.affectedCount} pages
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onInspect(f)}
                        className="px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                        style={{ borderColor: 'var(--border-subtle)' }}
                      >
                        Inspect
                      </button>
                    </div>
                  </div>

                  {isMulti && isExpanded && (
                    <div
                      className="pt-2 space-y-1.5 border-t max-h-60 overflow-y-auto"
                      style={{ borderColor: 'var(--border-subtle)' }}
                    >
                      {g.items.map((item) => (
                        <button
                          key={item.finding_id}
                          type="button"
                          onClick={() => onInspect(item)}
                          className="w-full text-left p-2.5 rounded-lg border flex flex-col gap-1 cursor-pointer hover:bg-[var(--bg-surface-hover)]"
                          style={{
                            background: 'var(--bg-surface)',
                            borderColor: 'var(--border-subtle)',
                          }}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <code
                              className="text-[11px] font-mono font-semibold"
                              style={{ color: 'var(--tone-cyan-text)' }}
                            >
                              {item.finding_id}
                            </code>
                            <StatusPill status={item.status} />
                          </div>
                          <div className="text-[11px] font-mono text-[var(--text-secondary)] break-all">
                            {item.asset}
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )
            })
          ) : (
            filtered.map((f) => (
              <button
                key={f.finding_id}
                type="button"
                onClick={() => onInspect(f)}
                className="w-full text-left sentinel-card-elevated p-3.5 space-y-2 cursor-pointer"
              >
                <div className="flex items-start justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <SeverityBadge severity={f.severity} />
                    <code
                      className="text-[11px] font-mono font-bold"
                      style={{ color: 'var(--tone-cyan-text)' }}
                    >
                      {f.finding_id}
                    </code>
                    <code className="text-[11px] font-mono px-1.5 py-0.5 rounded tone-slate">
                      {f.check_id}
                    </code>
                  </div>
                  <StatusPill status={f.status} />
                </div>
                <div className="text-[13px] font-semibold leading-snug text-[var(--text-primary)]">
                  {f.title}
                </div>
                <div className="text-[11px] font-mono text-[var(--text-secondary)] break-all">
                  {f.asset}
                </div>
                <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                  <span className="truncate pr-2">{f.compliance.cwe_id} • {Math.round(f.confidence * 100)}%</span>
                  {f.ai_triage?.grounding_verified ? (
                    <span className="font-semibold shrink-0" style={{ color: 'var(--tone-emerald-text)' }}>
                      AI Verified
                    </span>
                  ) : (
                    <span className="shrink-0">Inspect →</span>
                  )}
                </div>
              </button>
            ))
          )}
        </div>

        {/* Desktop Sortable Table */}
        <div
          className="hidden md:block overflow-x-auto rounded-xl border"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
        <table className="sentinel-table table-fixed w-full min-w-[960px]">
          <colgroup>
            <col className="w-[96px]" />
            <col className="w-[120px]" />
            <col className="w-[112px]" />
            <col />
            <col className="w-[128px]" />
            <col className="w-[132px]" />
            <col className="w-[144px]" />
          </colgroup>
          <caption id="findings-table-caption" className="visually-hidden">
            Normalized Security Findings and AI Triage Table ({rowCountLabel})
          </caption>
          <thead>
            <tr>
              <th scope="col" aria-sort={sortField === 'finding_id' ? sortDir : undefined}>
                <button
                  type="button"
                  aria-description="Sortable"
                  onClick={() => handleSort('finding_id', 'Finding ID')}
                >
                  ID {renderSortIcon('finding_id')}
                </button>
              </th>
              <th scope="col" aria-sort={sortField === 'severity' ? sortDir : undefined}>
                <button
                  type="button"
                  aria-description="Sortable"
                  onClick={() => handleSort('severity', 'Severity')}
                >
                  Severity {renderSortIcon('severity')}
                </button>
              </th>
              <th scope="col" aria-sort={sortField === 'check_id' ? sortDir : undefined}>
                <button
                  type="button"
                  aria-description="Sortable"
                  onClick={() => handleSort('check_id', 'Check ID')}
                >
                  Check {renderSortIcon('check_id')}
                </button>
              </th>
              <th scope="col">
                {viewMode === 'grouped' ? 'Observation & Affected Pages' : 'Observation & Asset'}
              </th>
              <th scope="col" aria-sort={sortField === 'confidence' ? sortDir : undefined}>
                <button
                  type="button"
                  aria-description="Sortable"
                  onClick={() => handleSort('confidence', 'Confidence')}
                >
                  Confidence {renderSortIcon('confidence')}
                </button>
              </th>
              <th scope="col">AI Grounding</th>
              <th scope="col" aria-sort={sortField === 'status' ? sortDir : undefined}>
                <button
                  type="button"
                  aria-description="Sortable"
                  onClick={() => handleSort('status', 'Review Status')}
                >
                  Review {renderSortIcon('status')}
                </button>
              </th>
            </tr>
          </thead>

          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="text-center py-10 text-sm text-[var(--text-secondary)]">
                  {scopeTab === 'actionable' && infoCount > 0 ? (
                    <div className="space-y-2">
                      <p>No actionable security issues match the active filters.</p>
                      <button
                        type="button"
                        onClick={() => handleTabChange('info')}
                        className="text-xs font-semibold hover:underline cursor-pointer"
                        style={{ color: 'var(--tone-cyan-text)' }}
                      >
                        View {infoCount} informational hints →
                      </button>
                    </div>
                  ) : (
                    'No findings match the active filter criteria.'
                  )}
                </td>
              </tr>
            ) : viewMode === 'grouped' ? (
              grouped.map((g) => {
                const f = g.representative
                const isExpanded = expandedGroups.has(g.groupKey)
                const isMulti = g.affectedCount > 1

                return (
                  <Fragment key={g.groupKey}>
                    <tr
                      tabIndex={0}
                      onClick={() => onInspect(f)}
                      onKeyDown={(e) => {
                        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                          e.preventDefault()
                          onInspect(f)
                        }
                      }}
                      aria-label={`Inspect finding ${f.finding_id}: ${f.title}`}
                      className="cursor-pointer"
                    >
                      <td className="font-mono font-semibold whitespace-nowrap">
                        <span style={{ color: 'var(--tone-cyan-text)' }}>{f.finding_id}</span>
                        {isMulti && (
                          <div className="text-[10px] font-normal text-[var(--text-muted)]">
                            +{g.affectedCount - 1} more
                          </div>
                        )}
                      </td>

                      <td>
                        <SeverityBadge severity={f.severity} />
                      </td>

                      <td className="font-mono text-xs font-semibold whitespace-nowrap">
                        {f.check_id}
                      </td>

                      <td className="min-w-0 overflow-hidden">
                        <div className="font-semibold text-[var(--text-primary)] leading-snug">
                          {f.title}
                        </div>

                        <div className="flex items-center gap-2 flex-wrap mt-1 min-w-0">
                          {isMulti ? (
                            <button
                              type="button"
                              aria-expanded={isExpanded}
                              onClick={(e) => {
                                e.stopPropagation()
                                toggleGroupExpand(g.groupKey)
                              }}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold tone-cyan hover:brightness-105 cursor-pointer"
                            >
                              {isExpanded ? (
                                <ChevronDown className="w-3 h-3" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="w-3 h-3" aria-hidden="true" />
                              )}
                              {g.uniqueAssets === g.affectedCount
                                ? `${g.affectedCount} pages affected`
                                : `${g.affectedCount} instances (${g.uniqueAssets} pages)`}
                            </button>
                          ) : (
                            <span
                              className="block max-w-full font-mono text-[11px] text-[var(--text-secondary)] truncate"
                              title={f.asset}
                            >
                              {f.asset}
                            </span>
                          )}
                        </div>

                        <div className="text-[10px] text-[var(--text-muted)] mt-1">
                          {f.compliance.owasp_top10_2025} • {f.compliance.cwe_id}
                        </div>
                      </td>

                      <td className="font-mono text-xs font-semibold whitespace-nowrap">
                        {Math.round(f.confidence * 100)}%
                      </td>

                      <td className="whitespace-nowrap">
                        {g.aiCount > 0 ? (
                          g.verifiedCount === g.aiCount ? (
                            <span
                              className="inline-flex items-center gap-1 text-xs font-semibold"
                              style={{ color: 'var(--tone-emerald-text)' }}
                            >
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              Verified
                            </span>
                          ) : (
                            <span
                              className="inline-flex items-center gap-1 text-xs font-semibold"
                              style={{ color: 'var(--tone-amber-text)' }}
                            >
                              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                              {g.verifiedCount}/{g.aiCount} Verified
                            </span>
                          )
                        ) : (
                          <span className="text-xs text-[var(--text-muted)]">Rules Only</span>
                        )}
                      </td>

                      <td className="whitespace-nowrap">
                        {isMulti && g.reviewedCount > 0 && g.reviewedCount < g.affectedCount ? (
                          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold tone-cyan">
                            {g.reviewedCount}/{g.affectedCount} Reviewed
                          </span>
                        ) : (
                          <StatusPill status={f.status} />
                        )}
                      </td>
                    </tr>

                    {isMulti && isExpanded && (
                      <tr className="nested-group-row" style={{ background: 'var(--bg-surface-elevated)' }}>
                        <td colSpan={7} className="!p-0 max-w-0 overflow-hidden">
                          <div
                            className="w-full min-w-0 overflow-hidden px-4 py-3 sm:pl-12 space-y-1.5 border-l-2"
                            style={{ borderColor: 'var(--accent-cyan)' }}
                          >
                            <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)] mb-2 break-words">
                              Affected URLs for {f.check_id} ({g.affectedCount}) — click any row to inspect evidence
                            </div>
                            <div className="max-h-64 overflow-y-auto overflow-x-hidden space-y-1 pr-1">
                              {g.items.map((item) => (
                                <button
                                  key={item.finding_id}
                                  type="button"
                                  onClick={() => onInspect(item)}
                                  className="w-full min-w-0 overflow-hidden text-left px-3 py-2 rounded-lg border flex items-center justify-between gap-3 hover:bg-[var(--bg-surface-hover)] cursor-pointer transition-colors"
                                  style={{
                                    background: 'var(--bg-surface)',
                                    borderColor: 'var(--border-subtle)',
                                  }}
                                >
                                  <div className="flex items-center gap-2.5 min-w-0 flex-1 overflow-hidden">
                                    <code
                                      className="text-[11px] font-mono font-semibold shrink-0"
                                      style={{ color: 'var(--tone-cyan-text)' }}
                                    >
                                      {item.finding_id}
                                    </code>
                                    <span
                                      className="block min-w-0 flex-1 text-xs font-mono text-[var(--text-primary)] truncate"
                                      title={item.asset}
                                    >
                                      {item.asset}
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-2.5 shrink-0">
                                    <span className="text-[11px] font-mono text-[var(--text-muted)]">
                                      {Math.round(item.confidence * 100)}%
                                    </span>
                                    <StatusPill status={item.status} />
                                  </div>
                                </button>
                              ))}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })
            ) : (
              filtered.map((f) => (
                <tr
                  key={f.finding_id}
                  tabIndex={0}
                  onClick={() => onInspect(f)}
                  onKeyDown={(e) => {
                    if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault()
                      onInspect(f)
                    }
                  }}
                  aria-label={`Inspect finding ${f.finding_id}: ${f.title}`}
                  className="cursor-pointer"
                >
                  <td className="font-mono font-semibold whitespace-nowrap" style={{ color: 'var(--tone-cyan-text)' }}>
                    {f.finding_id}
                  </td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="font-mono text-xs font-semibold whitespace-nowrap">{f.check_id}</td>
                  <td className="min-w-0 overflow-hidden">
                    <div className="font-semibold text-[var(--text-primary)] leading-snug">
                      {f.title}
                    </div>
                    <div
                      className="font-mono text-[11px] text-[var(--text-secondary)] truncate mt-0.5"
                      title={f.asset}
                    >
                      {f.asset}
                    </div>
                    <div className="text-[10px] text-[var(--text-muted)] mt-0.5">
                      {f.compliance.owasp_top10_2025} • {f.compliance.cwe_id}
                    </div>
                  </td>
                  <td className="font-mono text-xs font-semibold whitespace-nowrap">
                    {Math.round(f.confidence * 100)}%
                  </td>
                  <td className="whitespace-nowrap">
                    {f.ai_triage ? (
                      f.ai_triage.grounding_verified ? (
                        <span
                          className="inline-flex items-center gap-1 text-xs font-semibold"
                          style={{ color: 'var(--tone-emerald-text)' }}
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Verified
                        </span>
                      ) : (
                        <span
                          className="inline-flex items-center gap-1 text-xs font-semibold"
                          style={{ color: 'var(--tone-amber-text)' }}
                        >
                          <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                          Flagged
                        </span>
                      )
                    ) : (
                      <span className="text-xs text-[var(--text-muted)]">Rules Only</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap">
                    <StatusPill status={f.status} />
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
        </div>
      </div>
    </div>
  )
}
