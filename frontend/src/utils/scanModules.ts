export type ScanModuleId =
  | 'tls_crypto'
  | 'headers_csp'
  | 'cookies_cors'
  | 'tech_supply_chain'
  | 'sensitive_exposure'
  | 'api_surface'
  | 'dns_email_infra'
  | 'content_secrets'

export interface ScanModuleDef {
  id: ScanModuleId
  label: string
  description: string
}

export const SCAN_MODULES: ScanModuleDef[] = [
  {
    id: 'tls_crypto',
    label: 'TLS & Crypto',
    description: 'Protocol version, cipher strength, key algorithm & bit length, ALPN, cert chain & grade',
  },
  {
    id: 'headers_csp',
    label: 'Headers & CSP',
    description: 'HSTS, CSP AST directives, frame protections, permissions policy & referrer policy',
  },
  {
    id: 'cookies_cors',
    label: 'Cookies & CORS',
    description: 'Cookie attributes, SameSite posture, redirect chains & passive CORS origin checks',
  },
  {
    id: 'tech_supply_chain',
    label: 'Tech & JS Intel',
    description: 'Stack/WAF/CDN fingerprinting, outdated libraries, JS secrets & DOM sink heuristics',
  },
  {
    id: 'sensitive_exposure',
    label: 'Exposed Files',
    description: 'Signature-verified checks for .git, .env, actuators, .DS_Store & JS source maps',
  },
  {
    id: 'api_surface',
    label: 'API & GraphQL',
    description: 'OPTIONS HTTP methods, OpenAPI/Swagger specs, GraphQL probes & rate-limit headers',
  },
  {
    id: 'dns_email_infra',
    label: 'DNS & CT Subdomains',
    description: 'SPF, DMARC, CAA, DNSSEC, MTA-STS, MX/NS & Certificate Transparency subdomains',
  },
  {
    id: 'content_secrets',
    label: 'DOM & Secrets',
    description: 'SRI integrity, mixed content, form hygiene, embedded HTML secret patterns & PromptGuard',
  },
]

export const ALL_SCAN_MODULE_IDS: ScanModuleId[] = SCAN_MODULES.map((m) => m.id)

export const DEFAULT_STANDARD_MODULES: ScanModuleId[] = [
  'tls_crypto',
  'headers_csp',
  'cookies_cors',
  'tech_supply_chain',
  'content_secrets',
  'dns_email_infra',
]

export const QUICK_PASSIVE_MODULES: ScanModuleId[] = [
  'tls_crypto',
  'headers_csp',
  'cookies_cors',
  'content_secrets',
]

export const API_SURFACE_MODULES: ScanModuleId[] = [
  'tls_crypto',
  'headers_csp',
  'cookies_cors',
  'tech_supply_chain',
  'sensitive_exposure',
  'api_surface',
]

export const MODULE_LABEL_MAP: Record<string, string> = Object.fromEntries(
  SCAN_MODULES.map((m) => [m.id, m.label]),
)

export function getPresetModules(profileId: string): ScanModuleId[] {
  switch (profileId) {
    case 'deep_scan':
      return [...ALL_SCAN_MODULE_IDS]
    case 'api_surface':
      return [...API_SURFACE_MODULES]
    case 'passive_quick':
      return [...QUICK_PASSIVE_MODULES]
    case 'passive_standard':
    case 'strict_compliance':
    case 'lab_controlled':
    default:
      return [...DEFAULT_STANDARD_MODULES]
  }
}

export function sameModuleSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false
  const setA = new Set(a)
  return b.every((item) => setA.has(item))
}
