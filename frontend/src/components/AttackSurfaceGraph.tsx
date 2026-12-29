import { AlertOctagon, Globe, Lock, ShieldBan, ShieldCheck } from 'lucide-react'
import type { ScanRun, Severity } from '../types'

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
const SEV_NODE_COLOR: Record<Severity | 'clean', string> = {
  critical: '#e11d48',
  high: '#ea580c',
  medium: '#d97706',
  low: '#0284c7',
  info: '#64748b',
  clean: '#059669',
}

export function AttackSurfaceGraph({ scan }: { scan: ScanRun }) {
  // Determine worst severity per discovered asset URL
  const assetSeverity = new Map<string, Severity | 'clean'>()
  for (const a of scan.assets) {
    assetSeverity.set(a.final_url, 'clean')
  }
  for (const f of scan.findings) {
    const cur = assetSeverity.get(f.asset)
    if (!cur || cur === 'clean' || SEV_RANK[f.severity] > SEV_RANK[cur]) {
      assetSeverity.set(f.asset, f.severity)
    }
  }

  const nodes = scan.assets.slice(0, 12)
  const blockedNodes = scan.blocked_urls.slice(0, 6)
  const width = 880
  const height = Math.max(360, Math.max(nodes.length, blockedNodes.length) * 56 + 60)

  const originX = 110
  const originY = height / 2

  return (
    <div className="space-y-6">
      {/* Interactive SVG Topology */}
      <div className="sentinel-card p-4 sm:p-5 overflow-x-auto">
        <div className="flex items-center justify-between gap-4 mb-4 flex-wrap">
          <div>
            <h2 className="text-base font-bold">
              Attack-Surface &amp; ScopeGuard Boundary Topology
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              In-scope discovered assets colored by highest severity vs. out-of-scope URLs and redirects quarantined by ScopeGuard.
            </p>
          </div>
          <div className="flex items-center gap-3 text-[11px] text-[var(--text-primary)] flex-wrap">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Clean / Hardened
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Medium
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-orange-500" /> High / Critical
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> Blocked by ScopeGuard
            </span>
          </div>
        </div>

        <p className="md:hidden text-[11px] text-[var(--text-muted)] mb-2">
          Swipe horizontally to pan the full topology diagram.
        </p>

        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full min-w-[680px] h-auto"
          role="img"
          aria-label="Attack surface topology showing authorized assets and blocked out-of-scope boundary"
        >
          {/* Scope Boundary Firewall Line */}
          <line
            x1="575"
            y1="26"
            x2="575"
            y2={height - 20}
            stroke="var(--accent-rose)"
            strokeOpacity="0.65"
            strokeWidth="2"
            strokeDasharray="6 6"
          />
          <text
            x="575"
            y="16"
            textAnchor="middle"
            fill="var(--tone-rose-text)"
            fontSize="10"
            fontWeight="700"
            className="font-mono"
          >
            SCOPEGUARD BOUNDARY
          </text>

          {/* Edges: Origin -> In-Scope Assets */}
          {nodes.map((asset, i) => {
            const y = ((i + 1) / (nodes.length + 1)) * (height - 40) + 20
            const sev = assetSeverity.get(asset.final_url) || 'clean'
            const color = SEV_NODE_COLOR[sev]
            return (
              <g key={asset.final_url + i}>
                <path
                  d={`M ${originX + 68} ${originY} C ${originX + 145} ${originY}, 240 ${y}, 310 ${y}`}
                  fill="none"
                  stroke={color}
                  strokeOpacity="0.52"
                  strokeWidth="2"
                />
                <rect
                  x="310"
                  y={y - 18}
                  width="235"
                  height="36"
                  rx="10"
                  fill="var(--bg-surface-elevated)"
                  stroke={color}
                  strokeWidth="1.4"
                />
                <circle cx="326" cy={y} r="5" fill={color} />
                <text
                  x="339"
                  y={y - 2}
                  fill="var(--text-primary)"
                  fontSize="11.5"
                  fontWeight="600"
                  className="font-mono"
                >
                  {(() => {
                    try {
                      const p = new URL(asset.final_url).pathname
                      return p.length > 22 ? p.slice(0, 21) + '…' : p
                    } catch {
                      return asset.final_url.slice(0, 22)
                    }
                  })()}
                </text>
                <text
                  x="339"
                  y={y + 11}
                  fill="var(--text-secondary)"
                  fontSize="9.5"
                  className="font-mono"
                >
                  HTTP {asset.status_code ?? 'ERR'} • {asset.page_type} • {asset.response_time_ms.toFixed(0)}ms
                </text>
              </g>
            )
          })}

          {/* Blocked Out-of-Scope Nodes */}
          {blockedNodes.map((blk, i) => {
            const y = ((i + 1) / (blockedNodes.length + 1)) * (height - 40) + 20
            return (
              <g key={blk.url + i}>
                <path
                  d={`M 545 ${originY} C 570 ${originY}, 590 ${y}, 615 ${y}`}
                  fill="none"
                  stroke="var(--accent-rose)"
                  strokeDasharray="4 4"
                  strokeOpacity="0.65"
                  strokeWidth="1.6"
                />
                <rect
                  x="615"
                  y={y - 18}
                  width="245"
                  height="36"
                  rx="10"
                  fill="var(--tone-rose-bg)"
                  stroke="var(--tone-rose-border)"
                  strokeWidth="1.2"
                />
                <text
                  x="628"
                  y={y - 2}
                  fill="var(--tone-rose-text)"
                  fontSize="11"
                  fontWeight="700"
                  className="font-mono"
                >
                  BLOCKED [{blk.context}]
                </text>
                <text
                  x="628"
                  y={y + 11}
                  fill="var(--text-secondary)"
                  fontSize="9.5"
                  className="font-mono"
                >
                  {blk.url.length > 34 ? blk.url.slice(0, 33) + '…' : blk.url}
                </text>
              </g>
            )
          })}

          {/* Seed Origin Node */}
          <rect
            x="24"
            y={originY - 34}
            width="154"
            height="68"
            rx="14"
            fill="var(--tone-cyan-bg)"
            stroke="var(--accent-cyan)"
            strokeWidth="2"
          />
          <text
            x="101"
            y={originY - 8}
            textAnchor="middle"
            fill="var(--tone-cyan-text)"
            fontSize="10"
            fontWeight="700"
            className="font-mono"
          >
            AUTHORIZED SEED
          </text>
          <text
            x="101"
            y={originY + 10}
            textAnchor="middle"
            fill="var(--text-primary)"
            fontSize="12"
            fontWeight="700"
            className="font-mono"
          >
            {scan.tls_info?.host || 'target'}
          </text>
          <text
            x="101"
            y={originY + 24}
            textAnchor="middle"
            fill="var(--text-secondary)"
            fontSize="9.5"
            className="font-mono"
          >
            {scan.assets.length} assets • {scan.blocked_urls.length} blocked
          </text>
        </svg>
      </div>

      {/* TLS & Quarantined Boundary Details */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* TLS Transport Card */}
        <div className="sentinel-card p-5">
          <div className="flex items-center gap-2 mb-3">
            <Lock
              className="w-4 h-4"
              style={{ color: 'var(--tone-cyan-text)' }}
              aria-hidden="true"
            />
            <h3 className="text-sm font-bold">HTTPS / TLS Transport Inspection</h3>
          </div>
          {scan.tls_info ? (
            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div className="sentinel-card-elevated p-3">
                <dt className="text-[var(--text-secondary)]">HTTPS Enabled</dt>
                <dd className="font-mono font-bold mt-1">
                  {scan.tls_info.https_enabled ? (
                    <span
                      className="inline-flex items-center gap-1"
                      style={{ color: 'var(--tone-emerald-text)' }}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" /> Yes ({scan.tls_info.protocol_version || 'TLS'})
                    </span>
                  ) : (
                    <span
                      className="inline-flex items-center gap-1"
                      style={{ color: 'var(--tone-rose-text)' }}
                    >
                      <AlertOctagon className="w-3.5 h-3.5" aria-hidden="true" /> Plain HTTP
                    </span>
                  )}
                </dd>
              </div>
              <div className="sentinel-card-elevated p-3">
                <dt className="text-[var(--text-secondary)]">Host &amp; Port</dt>
                <dd className="font-mono font-semibold mt-1 text-[var(--text-primary)]">
                  {scan.tls_info.host}:{scan.tls_info.port}
                </dd>
              </div>
              <div className="sentinel-card-elevated p-3">
                <dt className="text-[var(--text-secondary)]">Cipher Suite</dt>
                <dd className="font-mono mt-1 truncate text-[var(--text-primary)]">
                  {scan.tls_info.cipher_name || 'N/A'}
                </dd>
              </div>
              <div className="sentinel-card-elevated p-3">
                <dt className="text-[var(--text-secondary)]">Certificate Expiry</dt>
                <dd className="font-mono mt-1 text-[var(--text-primary)]">
                  {scan.tls_info.days_until_expiry != null
                    ? `${scan.tls_info.days_until_expiry} days left`
                    : 'N/A'}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-xs text-[var(--text-secondary)]">No TLS handshake telemetry captured.</p>
          )}
        </div>

        {/* Quarantined URLs / ScopeGuard Audit */}
        <div className="sentinel-card p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <ShieldBan
                className="w-4 h-4"
                style={{ color: 'var(--tone-rose-text)' }}
                aria-hidden="true"
              />
              <h3 className="text-sm font-bold">ScopeGuard Quarantine Log</h3>
            </div>
            <span
              className="text-xs font-mono font-semibold"
              style={{ color: 'var(--tone-rose-text)' }}
            >
              {scan.blocked_urls.length} blocked
            </span>
          </div>
          {scan.blocked_urls.length === 0 ? (
            <p className="text-xs text-[var(--text-secondary)]">
              No out-of-scope URLs or redirects were encountered during this scan.
            </p>
          ) : (
            <ul className="space-y-2 max-h-56 overflow-y-auto pr-1">
              {scan.blocked_urls.map((b, i) => (
                <li key={i} className="sentinel-card-elevated p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <code
                      className="truncate font-semibold"
                      style={{ color: 'var(--tone-rose-text)' }}
                    >
                      {b.url}
                    </code>
                    <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded tone-rose shrink-0">
                      {b.context}
                    </span>
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)] mt-1">{b.reason}</div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Discovered Assets Inventory */}
      <div className="sentinel-card p-5">
        <div className="flex items-center gap-2 mb-3">
          <Globe
            className="w-4 h-4"
            style={{ color: 'var(--tone-cyan-text)' }}
            aria-hidden="true"
          />
          <h3 className="text-sm font-bold">Scoped Asset Inventory ({scan.assets.length})</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="sentinel-table">
            <caption className="visually-hidden">Discovered In-Scope Web Assets</caption>
            <thead>
              <tr>
                <th scope="col">URL</th>
                <th scope="col">Status</th>
                <th scope="col">Type</th>
                <th scope="col">Depth</th>
                <th scope="col">Bytes</th>
                <th scope="col">Latency</th>
              </tr>
            </thead>
            <tbody>
              {scan.assets.map((a, idx) => (
                <tr key={a.url + idx}>
                  <td className="font-mono text-xs text-[var(--text-primary)]">{a.final_url}</td>
                  <td className="font-mono text-xs text-[var(--text-primary)]">{a.status_code ?? 'ERR'}</td>
                  <td className="text-xs text-[var(--text-secondary)]">{a.page_type}</td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">{a.depth}</td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">
                    {(a.response_bytes / 1024).toFixed(1)} KB
                    {a.truncated && (
                      <span className="ml-1.5 text-[10px] font-semibold px-1.5 py-0.5 rounded tone-amber">
                        TRUNCATED
                      </span>
                    )}
                  </td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">{a.response_time_ms.toFixed(1)} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
