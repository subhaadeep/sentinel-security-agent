import { ArrowDown, ArrowUp, ArrowUpDown, CheckCircle2, Search, Sparkles } from 'lucide-react'
import { useMemo, useState } from 'react'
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

interface FindingsTableProps {
  findings: Finding[]
  onInspect: (finding: Finding) => void
}

export function FindingsTable({ findings, onInspect }: FindingsTableProps) {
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

  const handleSort = (field: SortField, label: string) => {
    const nextDir: 'ascending' | 'descending' =
      sortField === field && sortDir === 'ascending' ? 'descending' : 'ascending'
    setSortField(field)
    setSortDir(nextDir)
    setAnnouncement(`Sorted findings by ${label}, ${nextDir}, ${filtered.length} rows`)
  }

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    const base = findings.filter((f) => {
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
  }, [findings, search, sevFilter, statusFilter, sortField, sortDir, collator])

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return <ArrowUpDown className="w-3.5 h-3.5 opacity-45" aria-hidden="true" />
    return sortDir === 'ascending' ? (
      <ArrowUp className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
    ) : (
      <ArrowDown className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
    )
  }

  return (
    <div className="sentinel-card p-5 space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="relative flex-1 min-w-[220px] max-w-md">
          <Search
            className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2"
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

        <div className="flex items-center gap-2 flex-wrap">
          {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSevFilter(sev)}
              className="px-2.5 py-1 rounded-full text-xs font-semibold capitalize border transition-all cursor-pointer"
              style={{
                background: sevFilter === sev ? 'var(--accent-cyan)' : 'var(--bg-surface-elevated)',
                color: sevFilter === sev ? '#031520' : 'var(--text-secondary)',
                borderColor: sevFilter === sev ? 'var(--accent-cyan)' : 'var(--border-subtle)',
              }}
            >
              {sev}
            </button>
          ))}

          <select
            aria-label="Filter by review status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="sentinel-input !py-1.5 !px-2.5 !text-xs !w-auto"
          >
            <option value="all">All Statuses</option>
            {(['needs_review', 'confirmed', 'false_positive', 'accepted_risk', 'remediated'] as ReviewStatus[]).map(
              (st) => (
                <option key={st} value={st}>
                  {st.replace('_', ' ')}
                </option>
              ),
            )}
          </select>
        </div>
      </div>

      {/* Screen-reader live announcement for sort actions */}
      <div role="status" className="visually-hidden">
        {announcement}
      </div>

      <div
        role="region"
        aria-labelledby="findings-table-caption"
        tabIndex={0}
        className="overflow-x-auto rounded-xl border"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <table className="sentinel-table">
          <caption id="findings-table-caption" className="visually-hidden">
            Normalized Security Findings and AI Triage Table ({filtered.length} shown)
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
              <th scope="col">Observation &amp; Asset</th>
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
                  No findings match the active filter criteria.
                </td>
              </tr>
            ) : (
              filtered.map((f) => (
                <tr key={f.finding_id} onClick={() => onInspect(f)} className="cursor-pointer">
                  <td className="font-mono font-semibold text-cyan-400">{f.finding_id}</td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="font-mono text-xs">{f.check_id}</td>
                  <td className="max-w-md">
                    <div className="font-semibold text-[var(--text-primary)] leading-snug">
                      {f.title}
                    </div>
                    <div className="font-mono text-[11px] text-[var(--text-secondary)] truncate mt-0.5">
                      {f.asset}
                    </div>
                    <div className="text-[10px] text-[var(--text-muted)] mt-0.5">
                      {f.compliance.owasp_top10_2025} • {f.compliance.cwe_id}
                    </div>
                  </td>
                  <td className="font-mono text-xs font-semibold">
                    {Math.round(f.confidence * 100)}%
                  </td>
                  <td>
                    {f.ai_triage ? (
                      f.ai_triage.grounding_verified ? (
                        <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Verified
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-xs font-semibold text-amber-400">
                          <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                          Flagged
                        </span>
                      )
                    ) : (
                      <span className="text-xs text-[var(--text-muted)]">Rules Only</span>
                    )}
                  </td>
                  <td>
                    <StatusPill status={f.status} />
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
