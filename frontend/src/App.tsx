import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError } from './api/client'
import { AttackSurfaceGraph } from './components/AttackSurfaceGraph'
import { ComplianceMatrix } from './components/ComplianceMatrix'
import { DeepIntelView } from './components/DeepIntelView'
import { EvaluationView } from './components/EvaluationView'
import { FindingModal } from './components/FindingModal'
import { FindingsTable } from './components/FindingsTable'
import { LaunchScanModal } from './components/LaunchScanModal'
import { OverviewView } from './components/OverviewView'
import { PromptShieldLab } from './components/PromptShieldLab'
import { RetestDiffView } from './components/RetestDiffView'
import { SettingsView } from './components/SettingsView'
import { MobileBottomNav, Sidebar } from './components/Sidebar'
import { TopBar } from './components/TopBar'
import type {
  Finding,
  HealthResponse,
  NavTab,
  ReviewStatus,
  ScanListItem,
  ScanModuleMeta,
  ScanRun,
  ScopeConfig,
  StageMetric,
} from './types'
import { exportScanReport, type ExportFormat } from './utils/clientExports'
import { applyTheme, getStoredTheme, type ThemeChoice } from './utils/theme'

type ToastTone = 'info' | 'warning' | 'error' | 'success'

interface ToastState {
  msg: string
  tone: ToastTone
}

function scanRunToListItem(full: ScanRun): ScanListItem {
  return {
    scan_id: full.scan_id,
    target_url: full.scope.target_url,
    engagement_id: full.scope.engagement_id,
    operator: full.scope.operator,
    status: full.status,
    security_score: full.summary.security_score,
    grade: full.summary.grade,
    total_findings: full.summary.total_findings,
    assets_discovered: full.summary.assets_discovered,
    prompt_injections_neutralized: full.summary.prompt_injections_neutralized,
    ai_provider: full.ai_provider,
    severity_counts: full.summary.severity_counts,
    created_at: full.created_at,
    completed_at: full.completed_at,
  }
}

function mergeScanLists(
  serverScans: ScanListItem[],
  cache: Map<string, ScanRun>,
  deletedIds: Set<string>,
): ScanListItem[] {
  const byId = new Map<string, ScanListItem>()
  for (const s of serverScans) {
    if (!deletedIds.has(s.scan_id)) {
      byId.set(s.scan_id, s)
    }
  }
  const cachedItems: ScanListItem[] = []
  for (const [id, full] of cache.entries()) {
    if (deletedIds.has(id)) continue
    // Prefer cached ScanRun summary if we created/updated it locally in this session
    cachedItems.push(scanRunToListItem(full))
    byId.delete(id)
  }
  return [...cachedItems.reverse(), ...byId.values()]
}

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview')
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [serverModules, setServerModules] = useState<ScanModuleMeta[] | null>(null)
  const [scans, setScans] = useState<ScanListItem[]>([])
  const [selectedScan, setSelectedScan] = useState<ScanRun | null>(null)
  const [inspectedFinding, setInspectedFinding] = useState<Finding | null>(null)
  const [launchModalOpen, setLaunchModalOpen] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [isScanning, setIsScanning] = useState(false)
  const [isRescoring, setIsRescoring] = useState(false)
  const [liveStages, setLiveStages] = useState<StageMetric[]>([])
  const [activeStage, setActiveStage] = useState<string | null>(null)
  const [toast, setToast] = useState<ToastState | null>(null)
  const [theme, setTheme] = useState<ThemeChoice>(() => getStoredTheme())

  const scanCacheRef = useRef<Map<string, ScanRun>>(new Map())
  const deletedIdsRef = useRef<Set<string>>(new Set())
  const toastTimerRef = useRef<number | null>(null)
  const selectedScanIdRef = useRef<string | null>(null)

  useEffect(() => {
    selectedScanIdRef.current = selectedScan?.scan_id || null
  }, [selectedScan?.scan_id])

  const showToast = useCallback((msg: string, tone: ToastTone = 'info') => {
    setToast({ msg, tone })
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current)
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast((cur) => (cur?.msg === msg ? null : cur))
    }, tone === 'error' ? 6500 : 4800)
  }, [])

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current)
    }
  }, [])

  const cacheScanRun = useCallback((full: ScanRun) => {
    deletedIdsRef.current.delete(full.scan_id)
    scanCacheRef.current.delete(full.scan_id)
    scanCacheRef.current.set(full.scan_id, full)
  }, [])

  const loadScanDetail = useCallback(
    async (scanId: string, availableFallbackList?: ScanListItem[]) => {
      if (!scanId) return
      try {
        const full = await api.getScan(scanId)
        cacheScanRun(full)
        setSelectedScan(full)
      } catch (err) {
        const isNotFound = err instanceof ApiError && err.status === 404
        const cached = scanCacheRef.current.get(scanId)
        if (cached) {
          setSelectedScan(cached)
          if (isNotFound) {
            showToast(
              `Loaded ${scanId} from session cache (not found on this serverless instance).`,
              'warning',
            )
          }
          return
        }

        const fallbackPool = (availableFallbackList || scans).filter(
          (s) => s.scan_id !== scanId && !deletedIdsRef.current.has(s.scan_id),
        )
        const cachedFallback = [...scanCacheRef.current.values()].find(
          (s) => s.scan_id !== scanId && !deletedIdsRef.current.has(s.scan_id),
        )

        if (cachedFallback) {
          setSelectedScan(cachedFallback)
          showToast(
            `Scan '${scanId}' is unavailable on this instance — showing cached run ${cachedFallback.scan_id}.`,
            'warning',
          )
          return
        }

        for (const candidate of fallbackPool.slice(0, 3)) {
          try {
            const alt = await api.getScan(candidate.scan_id)
            cacheScanRun(alt)
            setSelectedScan(alt)
            showToast(
              `Scan '${scanId}' was unavailable (404) — switched to ${alt.scan_id}.`,
              'warning',
            )
            return
          } catch {
            // continue trying next candidate
          }
        }

        setSelectedScan(null)
        showToast(
          err instanceof Error
            ? `Could not load scan '${scanId}': ${err.message}`
            : `Could not load scan '${scanId}'.`,
          'error',
        )
      }
    },
    [cacheScanRun, scans, showToast],
  )

  const refreshData = useCallback(
    async (selectId?: string) => {
      try {
        const [h, list] = await Promise.all([api.health(), api.listScans()])
        setHealth(h)
        const merged = mergeScanLists(list.scans, scanCacheRef.current, deletedIdsRef.current)
        setScans(merged)
        const targetId = selectId || selectedScanIdRef.current || merged[0]?.scan_id
        if (targetId) {
          await loadScanDetail(targetId, merged)
        } else {
          setSelectedScan(null)
        }
      } catch (err) {
        console.error('Failed to refresh Sentinel data:', err)
        const cachedFallback = selectId ? scanCacheRef.current.get(selectId) : undefined
        if (cachedFallback) {
          setSelectedScan(cachedFallback)
        }
        showToast(
          err instanceof Error ? `API refresh failed: ${err.message}` : 'Unable to reach Sentinel API.',
          'error',
        )
      }
    },
    [loadScanDetail, showToast],
  )

  useEffect(() => {
    refreshData()
    api
      .listModules()
      .then((res) => {
        if (Array.isArray(res.modules) && res.modules.length > 0) {
          setServerModules(res.modules)
        }
      })
      .catch(() => {
        // gracefully fall back to static SCAN_MODULES catalog
      })
  }, [])

  // Sync color-scheme across browser tabs (Modern Web Guidance)
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'color-scheme') {
        const stored = getStoredTheme()
        setTheme(stored)
        applyTheme(stored)
      }
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])

  const registerCompletedScan = useCallback(
    (full: ScanRun) => {
      cacheScanRun(full)
      setSelectedScan(full)
      setScans((prev) => mergeScanLists(prev, scanCacheRef.current, deletedIdsRef.current))
    },
    [cacheScanRun],
  )

  const subscribeToStream = (scanId: string, streamUrl: string) => {
    setIsScanning(true)
    setLiveStages([])
    setActiveStage('initialize')
    setActiveTab('overview')

    const es = new EventSource(streamUrl)
    es.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data)
        if (data.type === 'stage_start') {
          setActiveStage(data.stage)
        } else if (data.type === 'stage_update') {
          setLiveStages((prev) => {
            const filtered = prev.filter((s) => s.stage !== data.stage)
            return [
              ...filtered,
              {
                stage: data.stage,
                status: data.status,
                duration_ms: data.duration_ms,
                summary: data.summary,
              },
            ]
          })
        } else if (data.type === 'scan_completed') {
          showToast(
            `Assessment ${scanId} complete — Grade ${data.grade} (${data.score}/100, ${data.total_findings} findings)`,
            'success',
          )
        } else if (data.type === 'scan_error') {
          showToast(`Scan halted by policy/error: ${data.error}`, 'error')
        } else if (data.type === 'stream_end') {
          es.close()
          setIsScanning(false)
          setActiveStage(null)
          refreshData(scanId)
        }
      } catch {
        // ignore keep-alive frames
      }
    }
    es.onerror = () => {
      es.close()
      setIsScanning(false)
      setActiveStage(null)
      refreshData(scanId)
    }
  }

  const toastForScanResult = (full: ScanRun, prefix: string) => {
    if (full.status === 'failed' || full.status === 'blocked') {
      const reason = full.error_message ? `: ${full.error_message}` : ''
      showToast(`${prefix} ${full.scan_id} ${full.status}${reason}`, 'error')
    } else if (full.status === 'completed') {
      showToast(
        `${prefix} ${full.scan_id} complete — Grade ${full.summary.grade} (${full.summary.security_score}/100, ${full.summary.total_findings} findings)`,
        'success',
      )
    } else {
      showToast(`${prefix} ${full.scan_id} finished with status: ${full.status}`, 'warning')
    }
  }

  const handleLaunchCustomScan = async (scope: Partial<ScopeConfig>) => {
    setIsScanning(true)
    setActiveStage('discover')
    setActiveTab('overview')
    try {
      const res = await api.startScan(scope)
      if (!res.stream_url || res.status === 'completed' || res.status === 'failed' || res.status === 'blocked') {
        const full = res as ScanRun
        registerCompletedScan(full)
        setIsScanning(false)
        setActiveStage(null)
        toastForScanResult(full, 'Assessment')
        return
      }
      subscribeToStream(res.scan_id, res.stream_url)
    } catch (err) {
      setIsScanning(false)
      setActiveStage(null)
      throw err
    }
  }

  const handleLaunchDojo = async (mode: 'vulnerable' | 'remediated', deepScan = false) => {
    setIsScanning(true)
    setActiveStage('discover')
    setActiveTab('overview')
    try {
      const res = await api.startDojoScan(mode, true, deepScan)
      if (!res.stream_url || res.status === 'completed' || res.status === 'failed' || res.status === 'blocked') {
        const full = res as ScanRun
        registerCompletedScan(full)
        setIsScanning(false)
        setActiveStage(null)
        toastForScanResult(full, `${deepScan ? 'Deep ' : ''}Demo Lab (${mode})`)
        return
      }
      subscribeToStream(res.scan_id, res.stream_url)
    } catch (err) {
      setIsScanning(false)
      setActiveStage(null)
      showToast(err instanceof Error ? err.message : 'Failed to start Dojo scan', 'error')
    }
  }

  const handleSaveReview = async (
    findingId: string,
    payload: { status: ReviewStatus; reviewer_notes: string; reviewed_by: string },
  ) => {
    if (!selectedScan) return
    const updated = await api.reviewFinding(selectedScan.scan_id, findingId, payload)
    registerCompletedScan(updated)
    try {
      const list = await api.listScans()
      setScans(mergeScanLists(list.scans, scanCacheRef.current, deletedIdsRef.current))
    } catch {
      // keep locally merged list if secondary refresh fails
    }
    showToast(`Recorded human review decision for ${findingId}: ${payload.status}`, 'success')
  }

  const handleRescoreScan = async (scanId: string) => {
    setIsRescoring(true)
    try {
      const updated = await api.rescoreScan(scanId)
      registerCompletedScan(updated)
      showToast(
        `Recalculated score for ${scanId}: ${updated.summary.security_score.toFixed(1)}/100 (Grade ${updated.summary.grade}).`,
        'success',
      )
    } catch (err) {
      showToast(
        err instanceof Error ? `Rescore failed: ${err.message}` : `Unable to rescore ${scanId}.`,
        'error',
      )
    } finally {
      setIsRescoring(false)
    }
  }

  const handleDeleteScan = async (scanId: string) => {
    try {
      await api.deleteScan(scanId)
      deletedIdsRef.current.add(scanId)
      scanCacheRef.current.delete(scanId)

      let serverScans: ScanListItem[] = scans
      try {
        const list = await api.listScans()
        serverScans = list.scans
      } catch {
        // still drop locally
      }
      const merged = mergeScanLists(serverScans, scanCacheRef.current, deletedIdsRef.current)
      setScans(merged)
      if (selectedScan?.scan_id === scanId) {
        if (merged[0]) {
          await loadScanDetail(merged[0].scan_id, merged)
        } else {
          setSelectedScan(null)
        }
      }
      showToast(`Deleted scan ${scanId}`, 'success')
    } catch (err) {
      if (err instanceof ApiError && err.status === 404 && scanCacheRef.current.has(scanId)) {
        deletedIdsRef.current.add(scanId)
        scanCacheRef.current.delete(scanId)
        const remaining = scans.filter((s) => s.scan_id !== scanId)
        setScans(remaining)
        if (selectedScan?.scan_id === scanId) {
          if (remaining[0]) {
            await loadScanDetail(remaining[0].scan_id, remaining)
          } else {
            setSelectedScan(null)
          }
        }
        showToast(
          `Removed ${scanId} from session (already absent on this serverless instance).`,
          'warning',
        )
        return
      }
      showToast(
        err instanceof Error ? `Failed to delete ${scanId}: ${err.message}` : `Failed to delete ${scanId}.`,
        'error',
      )
    }
  }

  const handleExport = useCallback(
    async (scan: ScanRun, format: ExportFormat) => {
      const result = await exportScanReport(scan, format)
      if (result.mode === 'server') {
        showToast(result.message, 'success')
      } else if (result.mode === 'client_fallback') {
        showToast(result.message, 'warning')
      } else {
        showToast(result.message, 'error')
      }
    },
    [showToast],
  )

  const toastToneClass =
    toast?.tone === 'error'
      ? 'tone-rose'
      : toast?.tone === 'warning'
        ? 'tone-amber'
        : toast?.tone === 'success'
          ? 'tone-emerald'
          : 'tone-cyan'

  return (
    <div className="min-h-screen flex">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        health={health}
        findingsCount={selectedScan?.summary.total_findings || 0}
        promptInjectionCount={selectedScan?.summary.prompt_injections_neutralized || 0}
        deepIntelCount={selectedScan?.deep_intel?.modules_executed?.length || 0}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          mobileNavOpen={mobileNavOpen}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          scans={scans}
          selectedScan={selectedScan}
          onSelectScan={(id) => {
            void loadScanDetail(id)
          }}
          onExport={(fmt) => {
            if (selectedScan) void handleExport(selectedScan, fmt)
          }}
          onOpenNewScan={() => setLaunchModalOpen(true)}
          onLaunchDojo={handleLaunchDojo}
          isScanning={isScanning}
          theme={theme}
          onThemeChange={setTheme}
        />

        {toast && (
          <div
            role={toast.tone === 'error' || toast.tone === 'warning' ? 'alert' : 'status'}
            aria-live={toast.tone === 'error' ? 'assertive' : 'polite'}
            className={`mx-4 sm:mx-6 mt-3 px-4 py-2.5 rounded-xl text-xs font-semibold animate-panel-in flex items-center justify-between gap-3 ${toastToneClass}`}
          >
            <span className="min-w-0 break-words">{toast.msg}</span>
            <button
              type="button"
              onClick={() => setToast(null)}
              aria-label="Dismiss notification"
              className="text-[11px] underline underline-offset-2 shrink-0 cursor-pointer opacity-80 hover:opacity-100"
            >
              Dismiss
            </button>
          </div>
        )}

        <main className="flex-1 p-3 sm:p-6 pb-24 lg:pb-6 max-w-[1440px] w-full mx-auto min-w-0">
          {activeTab === 'overview' && (
            <OverviewView
              scan={selectedScan}
              scans={scans}
              liveStages={liveStages}
              activeStage={activeStage}
              isScanning={isScanning}
              isRescoring={isRescoring}
              availableModules={serverModules || undefined}
              onSelectScan={(id) => {
                void loadScanDetail(id)
              }}
              onDeleteScan={handleDeleteScan}
              onRescoreScan={handleRescoreScan}
              onExport={(fmt) => {
                if (selectedScan) void handleExport(selectedScan, fmt)
              }}
              onInspectFinding={setInspectedFinding}
              onNavigate={setActiveTab}
              onLaunchDojo={handleLaunchDojo}
              onLaunchScan={handleLaunchCustomScan}
              onOpenNewScan={() => setLaunchModalOpen(true)}
            />
          )}

          {activeTab === 'findings' &&
            (selectedScan ? (
              <FindingsTable
                key={selectedScan.scan_id}
                findings={selectedScan.findings}
                onInspect={setInspectedFinding}
              />
            ) : (
              <div className="sentinel-card p-8 text-center text-sm text-[var(--text-secondary)]">
                Launch a scan or click &quot;Demo Lab&quot; to inspect findings.
              </div>
            ))}

          {activeTab === 'deep-intel' && (
            <DeepIntelView
              key={selectedScan?.scan_id || 'none'}
              scan={selectedScan}
              isScanning={isScanning}
              onRunDeepDemo={() => handleLaunchDojo('vulnerable', true)}
              onOpenNewScan={() => setLaunchModalOpen(true)}
            />
          )}

          {activeTab === 'topology' &&
            (selectedScan ? (
              <AttackSurfaceGraph scan={selectedScan} />
            ) : (
              <div className="sentinel-card p-8 text-center text-sm text-[var(--text-secondary)]">
                No active scan selected for topology visualization.
              </div>
            ))}

          {activeTab === 'compliance' &&
            (selectedScan ? (
              <ComplianceMatrix
                scan={selectedScan}
                onInspectFinding={setInspectedFinding}
              />
            ) : (
              <div className="sentinel-card p-8 text-center text-sm text-[var(--text-secondary)]">
                Run an assessment to populate the OWASP / ISO 27001 / NIST CSF compliance matrix.
              </div>
            ))}

          {activeTab === 'retest' && (
            <RetestDiffView
              scans={scans}
              isScanning={isScanning}
              onRunRemediatedDemo={() => handleLaunchDojo('remediated')}
            />
          )}

          {activeTab === 'prompt-shield' && <PromptShieldLab scan={selectedScan} />}

          {activeTab === 'evaluation' && <EvaluationView />}

          {activeTab === 'settings' && (
            <SettingsView
              health={health}
              theme={theme}
              onThemeChange={setTheme}
              onZapImported={(scan) => {
                registerCompletedScan(scan)
                showToast(
                  `Imported OWASP ZAP report ${scan.scan_id} (${scan.summary.total_findings} findings).`,
                  'success',
                )
                setActiveTab('findings')
              }}
            />
          )}
        </main>
      </div>

      <FindingModal
        finding={inspectedFinding}
        onClose={() => setInspectedFinding(null)}
        onSaveReview={handleSaveReview}
      />

      <LaunchScanModal
        open={launchModalOpen}
        availableModules={serverModules || undefined}
        onClose={() => setLaunchModalOpen(false)}
        onLaunch={handleLaunchCustomScan}
      />

      <MobileBottomNav
        activeTab={activeTab}
        onSelect={setActiveTab}
        onOpenMenu={() => setMobileNavOpen(true)}
        findingsCount={selectedScan?.summary.total_findings || 0}
        deepIntelCount={selectedScan?.deep_intel?.modules_executed?.length || 0}
      />
    </div>
  )
}

export default App
