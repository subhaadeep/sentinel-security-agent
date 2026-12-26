import { useCallback, useEffect, useState } from 'react'
import { api } from './api/client'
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
import { Sidebar } from './components/Sidebar'
import { TopBar } from './components/TopBar'
import type {
  Finding,
  HealthResponse,
  NavTab,
  ReviewStatus,
  ScanListItem,
  ScanRun,
  ScopeConfig,
  StageMetric,
} from './types'
import { applyTheme, getStoredTheme, type ThemeChoice } from './utils/theme'

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview')
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [scans, setScans] = useState<ScanListItem[]>([])
  const [selectedScan, setSelectedScan] = useState<ScanRun | null>(null)
  const [inspectedFinding, setInspectedFinding] = useState<Finding | null>(null)
  const [launchModalOpen, setLaunchModalOpen] = useState(false)
  const [isScanning, setIsScanning] = useState(false)
  const [liveStages, setLiveStages] = useState<StageMetric[]>([])
  const [activeStage, setActiveStage] = useState<string | null>(null)
  const [toast, setToast] = useState<string>('')
  const [theme, setTheme] = useState<ThemeChoice>(() => getStoredTheme())

  const showToast = useCallback((msg: string) => {
    setToast(msg)
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 4500)
  }, [])

  const loadScanDetail = useCallback(async (scanId: string) => {
    const full = await api.getScan(scanId)
    setSelectedScan(full)
  }, [])

  const refreshData = useCallback(
    async (selectId?: string) => {
      try {
        const [h, list] = await Promise.all([api.health(), api.listScans()])
        setHealth(h)
        setScans(list.scans)
        const targetId = selectId || selectedScan?.scan_id || list.scans[0]?.scan_id
        if (targetId) {
          await loadScanDetail(targetId)
        } else {
          setSelectedScan(null)
        }
      } catch (err) {
        console.error(err)
      }
    },
    [loadScanDetail, selectedScan?.scan_id],
  )

  useEffect(() => {
    refreshData()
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
          )
        } else if (data.type === 'scan_error') {
          showToast(`Scan halted by policy/error: ${data.error}`)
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

  const registerCompletedScan = useCallback((full: ScanRun) => {
    setSelectedScan(full)
    setScans((prev) => {
      const item: ScanListItem = {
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
      return [item, ...prev.filter((s) => s.scan_id !== full.scan_id)]
    })
  }, [])

  const handleLaunchCustomScan = async (scope: Partial<ScopeConfig>) => {
    setIsScanning(true)
    setActiveStage('discover')
    setActiveTab('overview')
    try {
      const res = await api.startScan(scope)
      if (res.status === 'completed' || !res.stream_url) {
        const full = res as ScanRun
        registerCompletedScan(full)
        setIsScanning(false)
        setActiveStage(null)
        showToast(
          `Assessment ${full.scan_id} complete — Grade ${full.summary.grade} (${full.summary.security_score}/100, ${full.summary.total_findings} findings)`,
        )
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
      if (res.status === 'completed' || !res.stream_url) {
        const full = res as ScanRun
        registerCompletedScan(full)
        setIsScanning(false)
        setActiveStage(null)
        showToast(
          `${deepScan ? 'Deep ' : ''}Demo Lab (${mode}) complete — Grade ${full.summary.grade} (${full.summary.security_score}/100, ${full.summary.total_findings} findings)`,
        )
        return
      }
      subscribeToStream(res.scan_id, res.stream_url)
    } catch (err) {
      setIsScanning(false)
      setActiveStage(null)
      showToast(err instanceof Error ? err.message : 'Failed to start Dojo scan')
    }
  }

  const handleSaveReview = async (
    findingId: string,
    payload: { status: ReviewStatus; reviewer_notes: string; reviewed_by: string },
  ) => {
    if (!selectedScan) return
    const updated = await api.reviewFinding(selectedScan.scan_id, findingId, payload)
    setSelectedScan(updated)
    const list = await api.listScans()
    setScans(list.scans)
    showToast(`Recorded human review decision for ${findingId}: ${payload.status}`)
  }

  const handleDeleteScan = async (scanId: string) => {
    await api.deleteScan(scanId)
    const list = await api.listScans()
    setScans(list.scans)
    if (selectedScan?.scan_id === scanId) {
      if (list.scans[0]) {
        await loadScanDetail(list.scans[0].scan_id)
      } else {
        setSelectedScan(null)
      }
    }
    showToast(`Deleted scan ${scanId}`)
  }

  return (
    <div className="min-h-screen flex">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        health={health}
        findingsCount={selectedScan?.summary.total_findings || 0}
        promptInjectionCount={selectedScan?.summary.prompt_injections_neutralized || 0}
        deepIntelCount={
          selectedScan?.deep_intel?.tech_stack?.length ||
          selectedScan?.deep_intel?.modules_executed?.length ||
          0
        }
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          scans={scans}
          selectedScan={selectedScan}
          onSelectScan={(id) => loadScanDetail(id)}
          onOpenNewScan={() => setLaunchModalOpen(true)}
          onLaunchDojo={handleLaunchDojo}
          isScanning={isScanning}
          theme={theme}
          onThemeChange={setTheme}
        />

        {toast && (
          <div
            role="status"
            aria-live="polite"
            className="mx-4 sm:mx-6 mt-3 px-4 py-2.5 rounded-xl text-xs font-semibold tone-cyan animate-panel-in"
          >
            {toast}
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              scan={selectedScan}
              scans={scans}
              liveStages={liveStages}
              activeStage={activeStage}
              isScanning={isScanning}
              onSelectScan={(id) => loadScanDetail(id)}
              onDeleteScan={handleDeleteScan}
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
                setSelectedScan(scan)
                refreshData(scan.scan_id)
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
        onClose={() => setLaunchModalOpen(false)}
        onLaunch={handleLaunchCustomScan}
      />
    </div>
  )
}

export default App
