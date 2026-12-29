import type {
  EvaluationResult,
  HealthResponse,
  ModulesResponse,
  ReviewStatus,
  ScanDiff,
  ScanListItem,
  ScanRun,
  ScopeConfig,
} from '../types'

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init)
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try {
      const data = await res.json()
      msg = data.detail || data.message || msg
    } catch {
      // ignore parse errors
    }
    throw new ApiError(msg, res.status)
  }
  return res.json() as Promise<T>
}

export const api = {
  health: () => req<HealthResponse>('/api/health'),
  listModules: () => req<ModulesResponse>('/api/modules'),
  profiles: () => req<{ profiles: Record<string, Record<string, unknown>> }>('/api/profiles'),
  listScans: () => req<{ scans: ScanListItem[] }>('/api/scans'),
  getScan: (scanId: string) => req<ScanRun>(`/api/scans/${encodeURIComponent(scanId)}`),
  deleteScan: (scanId: string) =>
    req<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, { method: 'DELETE' }),
  rescoreScan: (scanId: string) =>
    req<ScanRun>(`/api/scans/${encodeURIComponent(scanId)}/rescore`, { method: 'POST' }),

  startScan: (scope: Partial<ScopeConfig>) =>
    req<{ scan_id: string; status: string; stream_url?: string } & Partial<ScanRun>>('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(scope),
    }),

  startDojoScan: (mode: 'vulnerable' | 'remediated', enableAi = true, deepScan = false) =>
    req<{ scan_id: string; mode?: string; status: string; stream_url?: string } & Partial<ScanRun>>(
      '/api/scans/dojo',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, enable_ai_triage: enableAi, deep_scan: deepScan }),
      },
    ),

  reviewFinding: (
    scanId: string,
    findingId: string,
    payload: { status: ReviewStatus; reviewer_notes: string; reviewed_by: string },
  ) =>
    req<ScanRun>(
      `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/review`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  compareScans: (baselineId: string, retestId: string) =>
    req<ScanDiff>(
      `/api/compare?baseline_id=${encodeURIComponent(baselineId)}&retest_id=${encodeURIComponent(retestId)}`,
    ),

  testPromptSandbox: (text: string, location = 'html_comment') =>
    req<{
      detected: boolean
      risk_level: string
      sanitized_text: string
      matches: Array<{ pattern: string; matched_phrase: string; snippet: string; location: string }>
      defense_policy: Record<string, boolean>
    }>('/api/security/prompt-sandbox', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, location }),
    }),

  getLatestEvaluation: () => req<{ evaluation: EvaluationResult | null }>('/api/evaluation/latest'),
  runEvaluation: () => req<EvaluationResult>('/api/evaluation/run', { method: 'POST' }),

  testDatabase: (databaseUrl: string) =>
    req<{ ok: boolean; backend: string; masked_url: string; message: string }>(
      '/api/settings/test-db',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ database_url: databaseUrl }),
      },
    ),

  importZapJson: async (file: File): Promise<ScanRun> => {
    const form = new FormData()
    form.append('file', file)
    return req<ScanRun>('/api/zap/import', { method: 'POST', body: form })
  },
}
