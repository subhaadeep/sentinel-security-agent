import {
  AlertTriangle,
  Braces,
  CheckCircle2,
  Cpu,
  FileCode2,
  FileJson,
  Globe,
  KeyRound,
  Layers,
  Lock,
  Network,
  Radar,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import type { DeepIntel, ScanRun, TechFingerprint } from '../types'
import { MODULE_LABEL_MAP, SCAN_MODULES } from '../utils/scanModules'

interface DeepIntelViewProps {
  scan: ScanRun | null
  isScanning: boolean
  onRunDeepDemo: () => void
  onOpenNewScan: () => void
}

const RISKY_HTTP_METHODS = new Set(['TRACE', 'TRACK', 'PUT', 'DELETE', 'PATCH', 'CONNECT'])

function getTlsGradeTone(grade: string | null | undefined): string {
  if (!grade) return 'tone-slate'
  const g = grade.toUpperCase()
  if (g === 'A+' || g === 'A') return 'tone-emerald'
  if (g.startsWith('B')) return 'tone-cyan'
  if (g.startsWith('C')) return 'tone-amber'
  return 'tone-rose'
}

function asStringArray(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === 'string') return item
        if (item && typeof item === 'object') {
          return JSON.stringify(item)
        }
        return String(item ?? '')
      })
      .filter(Boolean)
  }
  if (typeof value === 'string' && value.trim()) return [value.trim()]
  return []
}

function formatBoolOrText(value: unknown): { ok: boolean | null; label: string } {
  if (typeof value === 'boolean') {
    return { ok: value, label: value ? 'Enabled' : 'Not Detected' }
  }
  if (Array.isArray(value)) {
    return value.length > 0
      ? { ok: true, label: value.join(', ') }
      : { ok: false, label: 'None observed' }
  }
  if (typeof value === 'string' && value.trim()) {
    const low = value.toLowerCase()
    if (low === 'false' || low === 'none' || low === 'missing' || low === 'absent') {
      return { ok: false, label: value }
    }
    return { ok: true, label: value }
  }
  if (value && typeof value === 'object') {
    const rec = value as Record<string, unknown>
    if (typeof rec.enabled === 'boolean') {
      return { ok: rec.enabled, label: rec.enabled ? 'Enabled' : 'Not Detected' }
    }
    if (typeof rec.present === 'boolean') {
      return { ok: rec.present, label: rec.present ? 'Present' : 'Not Detected' }
    }
    if (typeof rec.policy === 'string') {
      return { ok: true, label: rec.policy }
    }
  }
  return { ok: null, label: 'Not checked' }
}

function extractDmarcPolicy(records: string[]): string | null {
  for (const r of records) {
    const match = r.match(/\bp\s*=\s*([a-zA-Z]+)/i)
    if (match?.[1]) return match[1].toLowerCase()
  }
  return null
}

function formatCertEntity(entity: Record<string, string> | null | undefined): string {
  if (!entity) return 'Unavailable'
  return (
    entity.organizationName ||
    entity.O ||
    entity.commonName ||
    entity.CN ||
    Object.values(entity)[0] ||
    'Unavailable'
  )
}

function formatCategoryLabel(category: string): string {
  return category
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
}

export function DeepIntelView({
  scan,
  isScanning,
  onRunDeepDemo,
  onOpenNewScan,
}: DeepIntelViewProps) {
  const [subdomainFilter, setSubdomainFilter] = useState('')
  const [endpointFilter, setEndpointFilter] = useState('')

  const intel: DeepIntel = useMemo(() => {
    const raw = scan?.deep_intel
    return {
      tech_stack: raw?.tech_stack || [],
      waf_cdn: raw?.waf_cdn || [],
      js_endpoints: raw?.js_endpoints || [],
      js_bundles_inspected: raw?.js_bundles_inspected || 0,
      source_maps_found: raw?.source_maps_found || [],
      api_docs_found: raw?.api_docs_found || [],
      allowed_methods: raw?.allowed_methods || [],
      graphql_endpoints: raw?.graphql_endpoints || [],
      ct_subdomains:
        raw?.ct_subdomains && raw.ct_subdomains.length > 0
          ? raw.ct_subdomains
          : asStringArray(scan?.dns_posture?.ct_subdomains),
      modules_executed: raw?.modules_executed || [],
    }
  }, [scan])

  const groupedTech = useMemo(() => {
    const map = new Map<string, TechFingerprint[]>()
    for (const item of intel.tech_stack) {
      const key = item.category || 'other'
      const list = map.get(key) || []
      list.push(item)
      map.set(key, list)
    }
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [intel.tech_stack])

  const filteredSubdomains = useMemo(() => {
    const q = subdomainFilter.trim().toLowerCase()
    if (!q) return intel.ct_subdomains
    return intel.ct_subdomains.filter((h) => h.toLowerCase().includes(q))
  }, [intel.ct_subdomains, subdomainFilter])

  const filteredEndpoints = useMemo(() => {
    const q = endpointFilter.trim().toLowerCase()
    if (!q) return intel.js_endpoints
    return intel.js_endpoints.filter((ep) => ep.toLowerCase().includes(q))
  }, [intel.js_endpoints, endpointFilter])

  if (!scan) {
    return (
      <section className="sentinel-card p-8 sm:p-12 text-center space-y-4 max-w-2xl mx-auto mt-6 animate-panel-in">
        <div className="w-14 h-14 rounded-2xl pill-deep-active flex items-center justify-center mx-auto">
          <Radar className="w-7 h-7" aria-hidden="true" />
        </div>
        <h2 className="text-xl font-display font-extrabold">Deep Intelligence</h2>
        <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
          Run a Deep Scan to unlock full stack, TLS crypto, API surface, and JS intelligence across all 8 specialized non-destructive engines.
        </p>
        <div className="flex items-center justify-center gap-2.5 flex-wrap pt-1">
          <button
            type="button"
            disabled={isScanning}
            onClick={onOpenNewScan}
            className="pill-deep-active px-4 py-2 rounded-xl text-xs font-bold inline-flex items-center gap-2 cursor-pointer disabled:opacity-50"
          >
            <Radar className="w-4 h-4" aria-hidden="true" />
            Launch Deep Scan
          </button>
          <button
            type="button"
            disabled={isScanning}
            onClick={onRunDeepDemo}
            className="px-4 py-2 rounded-xl text-xs font-semibold pill-deep-idle cursor-pointer disabled:opacity-50"
          >
            Try Deep Demo Lab
          </button>
        </div>
      </section>
    )
  }

  const tls = scan.tls_info
  const dns = scan.dns_posture || {}
  const spfRecords = asStringArray(dns.spf)
  const dmarcRecords = asStringArray(dns.dmarc)
  const dmarcPolicy = extractDmarcPolicy(dmarcRecords)
  const caaRecords = asStringArray(dns.caa)
  const mxRecords = asStringArray(dns.mx ?? dns.mx_records)
  const nsRecords = asStringArray(dns.ns ?? dns.ns_records)
  const dnssecState = formatBoolOrText(dns.dnssec ?? dns.dnssec_enabled)
  const mtaStsState = formatBoolOrText(dns.mta_sts ?? dns.mta_sts_policy)

  const hasDeepIntelData =
    intel.modules_executed.length > 0 ||
    intel.tech_stack.length > 0 ||
    intel.waf_cdn.length > 0 ||
    intel.js_endpoints.length > 0 ||
    intel.js_bundles_inspected > 0 ||
    intel.source_maps_found.length > 0 ||
    intel.api_docs_found.length > 0 ||
    intel.allowed_methods.length > 0 ||
    intel.graphql_endpoints.length > 0 ||
    intel.ct_subdomains.length > 0 ||
    Boolean(tls?.tls_grade)

  const executedSet = new Set(intel.modules_executed)
  const riskyMethodsFound = intel.allowed_methods.filter((m) =>
    RISKY_HTTP_METHODS.has(m.toUpperCase()),
  )

  return (
    <div className="space-y-5 animate-panel-in">
      {/* Header / Context Banner */}
      <section className="sentinel-card p-4 sm:p-5 cyber-grid-bg">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider pill-deep-active">
                <Radar className="w-3 h-3" aria-hidden="true" />
                Deep Intelligence
              </span>
              <span className="font-mono text-[11px] px-2 py-0.5 rounded-full tone-slate">
                {scan.scan_id}
              </span>
              {scan.scope.deep_scan && (
                <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full tone-indigo">
                  Full 8-Engine Mode
                </span>
              )}
            </div>
            <h2 className="text-lg sm:text-xl font-display font-extrabold tracking-tight break-all">
              {scan.scope.target_url}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Stack fingerprinting, cryptographic posture, DNS/CT infrastructure, API discovery, and client-side JS bundle telemetry.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <button
              type="button"
              disabled={isScanning}
              onClick={onRunDeepDemo}
              className="px-3.5 py-2 rounded-xl text-xs font-semibold pill-deep-idle inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Radar className="w-3.5 h-3.5" aria-hidden="true" />
              Run Deep Demo
            </button>
            <button
              type="button"
              disabled={isScanning}
              onClick={onOpenNewScan}
              className="pill-deep-active px-3.5 py-2 rounded-xl text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              New Deep Scan
            </button>
          </div>
        </div>

        {/* Executed Modules Bar */}
        {intel.modules_executed.length > 0 && (
          <div className="mt-4 pt-3.5 border-t" style={{ borderColor: 'var(--border-subtle)' }}>
            <div className="text-[10.5px] font-bold uppercase tracking-wider text-[var(--text-muted)] mb-2">
              Specialized Engines Executed ({intel.modules_executed.length} / {SCAN_MODULES.length})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {SCAN_MODULES.map((mod) => {
                const ran = executedSet.has(mod.id)
                return (
                  <span
                    key={mod.id}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold ${
                      ran ? 'tone-emerald' : 'tone-slate opacity-65'
                    }`}
                  >
                    {ran ? (
                      <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />
                    ) : (
                      <XCircle className="w-3 h-3 shrink-0" aria-hidden="true" />
                    )}
                    {MODULE_LABEL_MAP[mod.id] || mod.label}
                  </span>
                )
              })}
            </div>
          </div>
        )}
      </section>

      {/* Legacy Scan Prompt Banner */}
      {!hasDeepIntelData && (
        <section
          role="note"
          className="sentinel-card p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 border"
          style={{
            borderColor: 'var(--tone-indigo-border)',
            background: 'var(--tone-indigo-bg)',
          }}
        >
          <div className="flex items-start gap-3">
            <Radar
              className="w-5 h-5 shrink-0 mt-0.5"
              style={{ color: 'var(--tone-indigo-text)' }}
              aria-hidden="true"
            />
            <div className="space-y-1">
              <h3 className="text-sm font-bold text-[var(--text-primary)]">
                Run a Deep Scan to unlock full stack, TLS crypto, API surface, and JS intelligence
              </h3>
              <p className="text-xs text-[var(--text-secondary)]">
                This stored assessment completed before Sentinel&apos;s Deep Intelligence telemetry was enabled. Basic TLS and DNS metadata captured at scan time is still shown below.
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={isScanning}
            onClick={onOpenNewScan}
            className="pill-deep-active px-4 py-2 rounded-xl text-xs font-bold shrink-0 cursor-pointer disabled:opacity-50"
          >
            Launch Deep Scan
          </button>
        </section>
      )}

      {/* Summary Strip (6 KPI Cards) */}
      <section
        aria-label="Deep Intelligence Summary Metrics"
        className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3"
      >
        {[
          {
            label: 'Executed Modules',
            value: `${intel.modules_executed.length}/${SCAN_MODULES.length}`,
            sub: intel.modules_executed.length === 8 ? 'Full coverage' : 'Selected engines',
            icon: Cpu,
            accent: 'var(--tone-indigo-text)',
          },
          {
            label: 'Tech Fingerprints',
            value: intel.tech_stack.length,
            sub: `${groupedTech.length} ${groupedTech.length === 1 ? 'category' : 'categories'}`,
            icon: Layers,
            accent: 'var(--tone-cyan-text)',
          },
          {
            label: 'WAF / CDN',
            value: intel.waf_cdn.length,
            sub: intel.waf_cdn.length > 0 ? intel.waf_cdn.slice(0, 2).join(', ') : 'None detected',
            icon: Shield,
            accent: 'var(--tone-emerald-text)',
          },
          {
            label: 'TLS Grade',
            value: tls?.tls_grade || (tls?.https_enabled ? 'TLS' : '—'),
            sub: tls?.protocol_version || (tls?.https_enabled ? 'HTTPS active' : 'HTTP only'),
            icon: Lock,
            accent: 'var(--accent-cyan)',
          },
          {
            label: 'JS Bundles',
            value: intel.js_bundles_inspected,
            sub: `${intel.js_endpoints.length} endpoints found`,
            icon: FileCode2,
            accent: 'var(--tone-amber-text)',
          },
          {
            label: 'CT Subdomains',
            value: intel.ct_subdomains.length,
            sub: 'Certificate transparency',
            icon: Globe,
            accent: 'var(--tone-cyan-text)',
          },
        ].map((kpi) => {
          const Icon = kpi.icon
          return (
            <div key={kpi.label} className="sentinel-card p-3.5 flex flex-col justify-between gap-1.5">
              <div className="flex items-center justify-between gap-1">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                  {kpi.label}
                </span>
                <Icon className="w-4 h-4 shrink-0" style={{ color: kpi.accent }} aria-hidden="true" />
              </div>
              <div className="text-2xl font-display font-extrabold font-mono leading-tight">
                {kpi.value}
              </div>
              <div className="text-[11px] text-[var(--text-muted)] truncate">{kpi.sub}</div>
            </div>
          )
        })}
      </section>

      {/* Row 1: Technology Stack + TLS Cryptographic Analysis */}
      <div className="grid grid-cols-1 xl:grid-cols-[1.15fr_1fr] gap-5">
        {/* Technology Stack & Edge/WAF Fingerprints */}
        <section className="sentinel-card p-4 sm:p-5 space-y-4 min-w-0">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div>
              <h3 className="text-sm font-bold flex items-center gap-2">
                <Server className="w-4 h-4" style={{ color: 'var(--accent-cyan)' }} aria-hidden="true" />
                Technology Stack &amp; Edge/WAF Fingerprints
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                Passive header, HTML, script URL, and runtime signature fingerprinting.
              </p>
            </div>
            <span className="text-xs font-mono font-semibold px-2.5 py-0.5 rounded-full tone-slate">
              {intel.tech_stack.length} detected
            </span>
          </div>

          {/* Edge / WAF / CDN Banner */}
          <div
            className="rounded-xl p-3 border flex items-center justify-between gap-3 flex-wrap"
            style={{
              background: 'var(--bg-surface-elevated)',
              borderColor: 'var(--border-subtle)',
            }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold">
              <ShieldCheck
                className="w-4 h-4 shrink-0"
                style={{ color: intel.waf_cdn.length > 0 ? 'var(--tone-emerald-text)' : 'var(--text-muted)' }}
                aria-hidden="true"
              />
              <span>WAF / CDN Edge</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {intel.waf_cdn.length > 0 ? (
                intel.waf_cdn.map((edge) => (
                  <span
                    key={edge}
                    className="text-[11px] font-semibold px-2.5 py-0.5 rounded-full tone-emerald"
                  >
                    {edge}
                  </span>
                ))
              ) : (
                <span className="text-[11px] font-mono text-[var(--text-muted)]">
                  No WAF/CDN signature observed
                </span>
              )}
            </div>
          </div>

          {groupedTech.length === 0 ? (
            <div className="sentinel-card-elevated p-6 text-center text-xs text-[var(--text-secondary)]">
              No technology fingerprints recorded for this scan yet.
            </div>
          ) : (
            <div className="space-y-3">
              {groupedTech.map(([category, items]) => (
                <div key={category} className="space-y-1.5">
                  <div className="text-[10.5px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
                    {formatCategoryLabel(category)} ({items.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {items.map((tech, idx) => (
                      <div
                        key={`${tech.name}-${tech.version || 'nv'}-${idx}`}
                        title={tech.evidence || undefined}
                        className="sentinel-card-elevated p-2.5 flex items-start justify-between gap-2 min-w-0"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="text-xs font-bold text-[var(--text-primary)] truncate">
                              {tech.name}
                            </span>
                            {tech.version && (
                              <span className="text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded tone-cyan">
                                v{tech.version}
                              </span>
                            )}
                          </div>
                          {tech.evidence && (
                            <p className="text-[10.5px] font-mono text-[var(--text-muted)] truncate mt-0.5">
                              {tech.evidence}
                            </p>
                          )}
                        </div>
                        <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded-full tone-slate shrink-0">
                          {Math.round((tech.confidence ?? 0) * 100)}%
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* TLS & Cryptographic Analysis */}
        <section className="sentinel-card p-4 sm:p-5 space-y-4 min-w-0">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold flex items-center gap-2">
                <KeyRound className="w-4 h-4" style={{ color: 'var(--tone-emerald-text)' }} aria-hidden="true" />
                TLS &amp; Cryptographic Analysis
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                Handshake cipher suite, public key algorithm, signature hash, ALPN &amp; certificate validity.
              </p>
            </div>
            <div
              className={`px-3 py-1.5 rounded-xl font-display font-extrabold text-xl font-mono shrink-0 leading-none ${getTlsGradeTone(
                tls?.tls_grade,
              )}`}
              aria-label={`TLS Grade: ${tls?.tls_grade || 'Unavailable'}`}
            >
              {tls?.tls_grade || '—'}
            </div>
          </div>

          {!tls ? (
            <div className="sentinel-card-elevated p-6 text-center text-xs text-[var(--text-secondary)]">
              TLS inspection data is not available for this assessment.
            </div>
          ) : (
            <div className="space-y-3">
              <dl className="grid grid-cols-2 gap-2.5 text-xs">
                {[
                  {
                    label: 'Protocol',
                    value: tls.https_enabled
                      ? tls.protocol_version || 'TLS (active)'
                      : 'HTTPS Disabled',
                  },
                  {
                    label: 'Cipher Suite',
                    value: tls.cipher_name
                      ? `${tls.cipher_name}${tls.cipher_bits ? ` (${tls.cipher_bits}b)` : ''}`
                      : 'N/A',
                  },
                  {
                    label: 'Public Key',
                    value: !tls.https_enabled
                      ? 'N/A (HTTP)'
                      : tls.key_algorithm
                        ? `${tls.key_algorithm}${tls.key_bits ? ` ${tls.key_bits}-bit` : ''}`
                        : 'Run Deep Scan',
                  },
                  {
                    label: 'Signature Alg',
                    value: !tls.https_enabled
                      ? 'N/A (HTTP)'
                      : tls.signature_algorithm || 'Run Deep Scan',
                  },
                  {
                    label: 'ALPN Protocol',
                    value: !tls.https_enabled
                      ? 'N/A (HTTP)'
                      : tls.alpn_protocol || 'Run Deep Scan',
                  },
                  {
                    label: 'Issuer',
                    value: formatCertEntity(tls.cert_issuer),
                  },
                  {
                    label: 'Expiry',
                    value:
                      tls.days_until_expiry != null
                        ? `${tls.days_until_expiry} days left`
                        : 'N/A',
                    tone:
                      tls.days_until_expiry != null && tls.days_until_expiry < 30
                        ? 'var(--tone-rose-text)'
                        : undefined,
                  },
                  {
                    label: 'Certificate Trust',
                    value:
                      tls.verified === true
                        ? 'Verified Chain'
                        : tls.verified === false
                          ? 'Unverified / Invalid'
                          : 'Unknown',
                    tone:
                      tls.verified === true
                        ? 'var(--tone-emerald-text)'
                        : tls.verified === false
                          ? 'var(--tone-rose-text)'
                          : undefined,
                  },
                ].map((field) => (
                  <div key={field.label} className="sentinel-card-elevated p-2.5 min-w-0">
                    <dt className="text-[10px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
                      {field.label}
                    </dt>
                    <dd
                      className="font-mono text-[11.5px] font-semibold mt-0.5 break-all"
                      style={{ color: field.tone || 'var(--text-primary)' }}
                    >
                      {field.value}
                    </dd>
                  </div>
                ))}
              </dl>

              {/* HTTP -> HTTPS Redirect Row */}
              <div
                className="rounded-xl p-3 border flex items-center justify-between gap-3 flex-wrap text-xs"
                style={{
                  background:
                    tls.http_redirects_to_https === true
                      ? 'var(--tone-emerald-bg)'
                      : tls.http_redirects_to_https === false
                        ? 'var(--tone-rose-bg)'
                        : 'var(--bg-surface-elevated)',
                  borderColor:
                    tls.http_redirects_to_https === true
                      ? 'var(--tone-emerald-border)'
                      : tls.http_redirects_to_https === false
                        ? 'var(--tone-rose-border)'
                        : 'var(--border-subtle)',
                }}
              >
                <span className="font-semibold">HTTP → HTTPS Redirect</span>
                <span
                  className="font-mono text-[11px] font-bold"
                  style={{
                    color:
                      tls.http_redirects_to_https === true
                        ? 'var(--tone-emerald-text)'
                        : tls.http_redirects_to_https === false
                          ? 'var(--tone-rose-text)'
                          : 'var(--text-muted)',
                  }}
                >
                  {tls.http_redirects_to_https === true
                    ? `Enforced${tls.http_redirect_target ? ` → ${tls.http_redirect_target}` : ''}`
                    : tls.http_redirects_to_https === false
                      ? 'Not enforced'
                      : 'Not observed'}
                </span>
              </div>

              {tls.error && (
                <div className="rounded-xl p-2.5 text-[11px] font-mono tone-rose flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="break-all">{tls.error}</span>
                </div>
              )}

              {/* SAN Hostnames */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[10.5px] font-bold uppercase tracking-wider text-[var(--text-muted)]">
                  <span>Subject Alternative Names (SANs)</span>
                  <span className="font-mono">{tls.san_hosts?.length || 0}</span>
                </div>
                {tls.san_hosts && tls.san_hosts.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto pr-1">
                    {tls.san_hosts.map((host) => (
                      <code
                        key={host}
                        className="text-[11px] font-mono px-2 py-0.5 rounded-md tone-slate"
                      >
                        {host}
                      </code>
                    ))}
                  </div>
                ) : (
                  <div className="text-[11px] text-[var(--text-muted)]">No SAN entries recorded.</div>
                )}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Row 2: DNS, Email Auth & CT Subdomains */}
      <section className="sentinel-card p-4 sm:p-5 space-y-4">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div>
            <h3 className="text-sm font-bold flex items-center gap-2">
              <Network className="w-4 h-4" style={{ color: 'var(--tone-cyan-text)' }} aria-hidden="true" />
              DNS, Email Auth &amp; Certificate Transparency Subdomains
            </h3>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Domain authentication policies for{' '}
              <code className="font-mono text-[var(--text-primary)]">
                {String(dns.domain || tls?.host || 'target')}
              </code>{' '}
              plus passive CT log discovery.
            </p>
          </div>
          <span className="text-xs font-mono font-semibold px-2.5 py-0.5 rounded-full tone-cyan">
            {intel.ct_subdomains.length} CT subdomains
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-[1.2fr_1fr] gap-4">
          {/* Email & Infrastructure Posture */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 content-start">
            {/* SPF */}
            <div className="sentinel-card-elevated p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                  SPF
                </span>
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                    spfRecords.length > 0 ? 'tone-emerald' : 'tone-amber'
                  }`}
                >
                  {spfRecords.length > 0 ? 'Present' : 'Missing'}
                </span>
              </div>
              <p className="text-[11px] font-mono text-[var(--text-muted)] break-all line-clamp-3">
                {spfRecords[0] || 'No v=spf1 TXT record observed'}
              </p>
            </div>

            {/* DMARC */}
            <div className="sentinel-card-elevated p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                  DMARC
                </span>
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                    dmarcPolicy === 'reject' || dmarcPolicy === 'quarantine'
                      ? 'tone-emerald'
                      : dmarcRecords.length > 0
                        ? 'tone-amber'
                        : 'tone-rose'
                  }`}
                >
                  {dmarcPolicy ? `p=${dmarcPolicy}` : dmarcRecords.length > 0 ? 'Present' : 'Missing'}
                </span>
              </div>
              <p className="text-[11px] font-mono text-[var(--text-muted)] break-all line-clamp-3">
                {dmarcRecords[0] || 'No _dmarc TXT record observed'}
              </p>
            </div>

            {/* CAA */}
            <div className="sentinel-card-elevated p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                  CAA
                </span>
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                    caaRecords.length > 0 ? 'tone-emerald' : 'tone-slate'
                  }`}
                >
                  {caaRecords.length > 0 ? `${caaRecords.length} record${caaRecords.length > 1 ? 's' : ''}` : 'None'}
                </span>
              </div>
              <p className="text-[11px] font-mono text-[var(--text-muted)] break-all line-clamp-2">
                {caaRecords.length > 0 ? caaRecords.join(' · ') : 'No CAA restrictions set'}
              </p>
            </div>

            {/* DNSSEC */}
            <div className="sentinel-card-elevated p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                  DNSSEC
                </span>
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                    dnssecState.ok === true
                      ? 'tone-emerald'
                      : dnssecState.ok === false
                        ? 'tone-slate'
                        : 'tone-slate'
                  }`}
                >
                  {dnssecState.ok === true ? 'Signed' : dnssecState.ok === false ? 'Unsigned' : 'N/A'}
                </span>
              </div>
              <p className="text-[11px] font-mono text-[var(--text-muted)]">{dnssecState.label}</p>
            </div>

            {/* MTA-STS */}
            <div className="sentinel-card-elevated p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                  MTA-STS
                </span>
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                    mtaStsState.ok === true ? 'tone-emerald' : 'tone-slate'
                  }`}
                >
                  {mtaStsState.ok === true ? 'Active' : mtaStsState.ok === false ? 'Absent' : 'N/A'}
                </span>
              </div>
              <p className="text-[11px] font-mono text-[var(--text-muted)] break-all">
                {mtaStsState.label}
              </p>
            </div>

            {/* MX / NS */}
            <div className="sentinel-card-elevated p-3 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--text-secondary)]">
                  MX / NS Records
                </span>
                <span className="text-[10px] font-mono font-bold text-[var(--text-muted)]">
                  {mxRecords.length} MX · {nsRecords.length} NS
                </span>
              </div>
              <p className="text-[11px] font-mono text-[var(--text-muted)] break-all line-clamp-2">
                {mxRecords.length > 0 || nsRecords.length > 0
                  ? [
                      mxRecords.length > 0 ? `MX: ${mxRecords.slice(0, 2).join(', ')}` : '',
                      nsRecords.length > 0 ? `NS: ${nsRecords.slice(0, 2).join(', ')}` : '',
                    ]
                      .filter(Boolean)
                      .join(' | ')
                  : 'Run Deep Scan for MX/NS telemetry'}
              </p>
            </div>
          </div>

          {/* CT Subdomains Scrollable List */}
          <div className="sentinel-card-elevated p-3.5 flex flex-col gap-2.5 min-w-0">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span className="text-xs font-bold flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5" style={{ color: 'var(--tone-cyan-text)' }} aria-hidden="true" />
                CT-Discovered Subdomains ({intel.ct_subdomains.length})
              </span>
              {intel.ct_subdomains.length > 6 && (
                <div className="relative w-full sm:w-44">
                  <label htmlFor="ct-subdomain-filter" className="visually-hidden">
                    Filter CT subdomains
                  </label>
                  <Search
                    className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    id="ct-subdomain-filter"
                    type="search"
                    value={subdomainFilter}
                    onChange={(e) => setSubdomainFilter(e.target.value)}
                    placeholder="Filter host..."
                    className="sentinel-input !py-1 !pl-8 !pr-2 !text-[11px] font-mono"
                  />
                </div>
              )}
            </div>

            {filteredSubdomains.length === 0 ? (
              <div className="text-xs text-[var(--text-muted)] py-6 text-center">
                {intel.ct_subdomains.length === 0
                  ? 'No CT subdomains discovered (run Deep Scan on a public domain).'
                  : 'No subdomains match your filter.'}
              </div>
            ) : (
              <ul className="space-y-1 max-h-56 overflow-y-auto pr-1 text-xs font-mono">
                {filteredSubdomains.map((sub) => (
                  <li
                    key={sub}
                    className="px-2.5 py-1.5 rounded-lg bg-[var(--bg-surface)] border flex items-center justify-between gap-2"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <span className="truncate text-[var(--text-primary)]">{sub}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* Row 3: API Surface, HTTP Methods & JS Bundle Intelligence */}
      <section className="sentinel-card p-4 sm:p-5 space-y-4">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div>
            <h3 className="text-sm font-bold flex items-center gap-2">
              <Terminal className="w-4 h-4" style={{ color: 'var(--tone-indigo-text)' }} aria-hidden="true" />
              API Surface, HTTP Methods &amp; JS Bundle Intelligence
            </h3>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Read-only OPTIONS verbs, OpenAPI/Swagger discovery, GraphQL endpoints, exposed source maps &amp; client-side API routes.
            </p>
          </div>
          {riskyMethodsFound.length > 0 && (
            <span className="text-[11px] font-bold px-2.5 py-0.5 rounded-full tone-rose inline-flex items-center gap-1">
              <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
              {riskyMethodsFound.length} risky HTTP verb{riskyMethodsFound.length > 1 ? 's' : ''}
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Left column: HTTP Methods, API Docs, GraphQL, Source Maps */}
          <div className="space-y-3">
            {/* OPTIONS Allowed Methods */}
            <div className="sentinel-card-elevated p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">OPTIONS Allowed Methods</span>
                <span className="text-[10px] font-mono text-[var(--text-muted)]">
                  {intel.allowed_methods.length} reported
                </span>
              </div>
              {intel.allowed_methods.length === 0 ? (
                <p className="text-xs text-[var(--text-muted)]">
                  No OPTIONS Allow header captured.
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {intel.allowed_methods.map((method) => {
                    const m = method.toUpperCase()
                    const risky = RISKY_HTTP_METHODS.has(m)
                    return (
                      <span
                        key={m}
                        className={`text-[11px] font-mono font-bold px-2.5 py-0.5 rounded-md ${
                          risky ? 'tone-rose' : 'tone-emerald'
                        }`}
                      >
                        {risky ? `⚠ ${m}` : m}
                      </span>
                    )
                  })}
                </div>
              )}
            </div>

            {/* OpenAPI / Swagger Docs */}
            <div className="sentinel-card-elevated p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold flex items-center gap-1.5">
                  <FileJson className="w-3.5 h-3.5" style={{ color: 'var(--tone-cyan-text)' }} aria-hidden="true" />
                  OpenAPI / Swagger Specs
                </span>
                <span
                  className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                    intel.api_docs_found.length > 0 ? 'tone-amber' : 'tone-slate'
                  }`}
                >
                  {intel.api_docs_found.length}
                </span>
              </div>
              {intel.api_docs_found.length === 0 ? (
                <p className="text-xs text-[var(--text-muted)]">No exposed API specs discovered.</p>
              ) : (
                <ul className="space-y-1 text-[11px] font-mono">
                  {intel.api_docs_found.map((url) => (
                    <li
                      key={url}
                      className="px-2.5 py-1.5 rounded-lg tone-amber break-all"
                    >
                      {url}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* GraphQL Endpoints */}
            <div className="sentinel-card-elevated p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold flex items-center gap-1.5">
                  <Braces className="w-3.5 h-3.5" style={{ color: 'var(--tone-indigo-text)' }} aria-hidden="true" />
                  GraphQL Endpoints
                </span>
                <span
                  className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                    intel.graphql_endpoints.length > 0 ? 'tone-indigo' : 'tone-slate'
                  }`}
                >
                  {intel.graphql_endpoints.length}
                </span>
              </div>
              {intel.graphql_endpoints.length === 0 ? (
                <p className="text-xs text-[var(--text-muted)]">No GraphQL endpoints detected.</p>
              ) : (
                <ul className="space-y-1 text-[11px] font-mono">
                  {intel.graphql_endpoints.map((url) => (
                    <li
                      key={url}
                      className="px-2.5 py-1.5 rounded-lg tone-indigo break-all"
                    >
                      {url}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* Exposed Source Maps */}
            <div className="sentinel-card-elevated p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold flex items-center gap-1.5">
                  <AlertTriangle
                    className="w-3.5 h-3.5"
                    style={{
                      color:
                        intel.source_maps_found.length > 0
                          ? 'var(--tone-rose-text)'
                          : 'var(--text-muted)',
                    }}
                    aria-hidden="true"
                  />
                  Exposed Source Maps (.js.map)
                </span>
                <span
                  className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                    intel.source_maps_found.length > 0 ? 'tone-rose' : 'tone-emerald'
                  }`}
                >
                  {intel.source_maps_found.length > 0
                    ? `${intel.source_maps_found.length} exposed`
                    : 'Clean'}
                </span>
              </div>
              {intel.source_maps_found.length === 0 ? (
                <p className="text-xs text-[var(--text-muted)]">
                  No publicly accessible JavaScript source maps detected.
                </p>
              ) : (
                <ul className="space-y-1 text-[11px] font-mono">
                  {intel.source_maps_found.map((url) => (
                    <li
                      key={url}
                      className="px-2.5 py-1.5 rounded-lg tone-rose break-all"
                    >
                      {url}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Right column: Extracted Client-Side JS API Endpoints */}
          <div className="sentinel-card-elevated p-3.5 flex flex-col gap-2.5 min-w-0">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div>
                <span className="text-xs font-bold flex items-center gap-1.5">
                  <FileCode2
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--tone-cyan-text)' }}
                    aria-hidden="true"
                  />
                  Extracted Client-Side JS API Endpoints
                </span>
                <p className="text-[11px] text-[var(--text-muted)] mt-0.5">
                  From {intel.js_bundles_inspected} inspected in-scope JS bundle
                  {intel.js_bundles_inspected === 1 ? '' : 's'}
                </p>
              </div>
              <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full tone-cyan">
                {intel.js_endpoints.length}
              </span>
            </div>

            {intel.js_endpoints.length > 6 && (
              <div className="relative">
                <label htmlFor="js-endpoint-filter" className="visually-hidden">
                  Filter extracted JS endpoints
                </label>
                <Search
                  className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  id="js-endpoint-filter"
                  type="search"
                  value={endpointFilter}
                  onChange={(e) => setEndpointFilter(e.target.value)}
                  placeholder="Filter endpoint path..."
                  className="sentinel-input !py-1.5 !pl-8 !pr-3 !text-xs font-mono"
                />
              </div>
            )}

            {filteredEndpoints.length === 0 ? (
              <div className="text-xs text-[var(--text-muted)] py-10 text-center">
                {intel.js_endpoints.length === 0
                  ? 'No client-side API routes extracted yet.'
                  : 'No endpoints match your filter.'}
              </div>
            ) : (
              <ul className="space-y-1.5 max-h-96 overflow-y-auto pr-1 text-xs font-mono">
                {filteredEndpoints.map((ep) => (
                  <li
                    key={ep}
                    className="px-3 py-1.5 rounded-lg bg-[var(--bg-surface)] border text-[var(--text-primary)] break-all"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    {ep}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>
    </div>
  )
}
