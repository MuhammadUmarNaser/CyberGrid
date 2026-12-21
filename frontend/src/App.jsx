import React, { useCallback, useEffect, useRef, useState } from 'react';
import DashboardLayout from './layouts/DashboardLayout.jsx';
import OverviewPage from './pages/OverviewPage.jsx';
import LogAnalysisPage from './pages/LogAnalysisPage.jsx';
import DistributedNodesPage from './pages/DistributedNodesPage.jsx';
import PerformancePage from './pages/PerformancePage.jsx';
import ThreatIntelligencePage from './pages/ThreatIntelligencePage.jsx';
import ReportsPage from './pages/ReportsPage.jsx';
import SettingsPage from './pages/SettingsPage.jsx';
import AIIntelligencePage from './pages/AIIntelligencePage.jsx';
import {
  fetchHealth,
  fetchSystemInfo,
  fetchDashboardSummary,
  fetchDatasets,
  fetchAnalysisById,
  runAnalysis,
  extractApiError,
} from './services/api.js';

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [apiHealth, setApiHealth] = useState(null);
  const [systemInfo, setSystemInfo] = useState(null);
  const [overview, setOverview] = useState(null);
  const [datasets, setDatasets] = useState([]);
  const [currentAnalysis, setCurrentAnalysis] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [bootError, setBootError] = useState('');

  // Sequence counter prevents stale async responses from overwriting newer runs.
  const activeRunSeqRef = useRef(0);

  const refreshAll = useCallback(async () => {
    try {
      const [health, sys, ov, ds] = await Promise.all([
        fetchHealth(),
        fetchSystemInfo(),
        fetchDashboardSummary(),
        fetchDatasets(),
      ]);
      setApiHealth(health);
      setSystemInfo(sys);
      setOverview(ov);
      setDatasets(ds);
      setCurrentAnalysis((prev) => {
        if (!ov?.latest_analysis) return null;
        if (!prev) return ov.latest_analysis;
        // Keep currently inspected run if it still exists in recent runs, else sync latest
        const stillExists = (ov.recent_runs || []).some(
          (r) => r.analysis_id === prev.analysis_id
        );
        return stillExists ? prev : ov.latest_analysis;
      });
      setBootError('');
    } catch (err) {
      setApiHealth(null);
      setBootError(
        `Backend unreachable: ${extractApiError(err)}. Start Flask on http://127.0.0.1:5000.`
      );
    }
  }, []);

  useEffect(() => {
    refreshAll();
    const timer = setInterval(async () => {
      try {
        const [health, ov] = await Promise.all([
          fetchHealth(),
          fetchDashboardSummary(true),
        ]);
        setApiHealth(health);
        setOverview((prev) => {
          if (
            prev &&
            prev.total_runs === ov.total_runs &&
            prev.processing_status === ov.processing_status &&
            prev.active_workers === ov.active_workers
          ) {
            return prev;
          }
          // Preserve full timeline/threats on existing latest_analysis if same run
          if (
            prev?.latest_analysis?.analysis_id &&
            prev.latest_analysis.analysis_id === ov?.latest_analysis?.analysis_id
          ) {
            return { ...ov, latest_analysis: prev.latest_analysis };
          }
          return ov;
        });
        if (!ov?.latest_analysis) {
          setCurrentAnalysis(null);
        }
        setBootError('');
      } catch {
        setApiHealth(null);
      }
    }, 5000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  const handleDatasetsChanged = useCallback(async () => {
    const [ds, ov] = await Promise.all([fetchDatasets(), fetchDashboardSummary()]);
    setDatasets(ds);
    setOverview(ov);
  }, []);

  const handleRunAnalysis = useCallback(
    async ({ datasetId, mode = 'sequential', workers = 4, rules }) => {
      const seq = ++activeRunSeqRef.current;
      setAnalyzing(true);
      try {
        const result = await runAnalysis({ datasetId, mode, workers, rules });
        // Only apply if this is still the latest run request
        if (seq === activeRunSeqRef.current) {
          setCurrentAnalysis(result);
          const ov = await fetchDashboardSummary();
          setOverview(ov);
        }
        return result;
      } finally {
        if (seq === activeRunSeqRef.current) {
          setAnalyzing(false);
        }
      }
    },
    []
  );

  const handleOpenAnalysis = useCallback(async (analysisId) => {
    if (!analysisId) return;
    const seq = ++activeRunSeqRef.current;
    try {
      const full = await fetchAnalysisById(analysisId);
      if (seq === activeRunSeqRef.current && full) {
        setCurrentAnalysis(full);
        setActiveTab('analysis');
        setBootError('');
      }
    } catch (err) {
      if (seq === activeRunSeqRef.current) {
        setBootError(extractApiError(err));
      }
    }
  }, []);

  const handleAnalysisNotFound = useCallback(
    async (missingId) => {
      setCurrentAnalysis((prev) => (prev?.analysis_id === missingId ? null : prev));
      try {
        const ov = await fetchDashboardSummary();
        setOverview(ov);
      } catch {
        // Ignore secondary refresh errors
      }
    },
    []
  );

  const handleQuickAnalyze = useCallback(async () => {
    const sample =
      datasets.find((d) => d.file_format === 'CSV' && d.is_sample) || datasets[0];
    if (!sample) return;
    try {
      await handleRunAnalysis({
        datasetId: sample.dataset_id,
        mode: 'sequential',
        rules: systemInfo?.default_rules,
      });
    } catch (err) {
      setBootError(extractApiError(err));
    }
  }, [datasets, handleRunAnalysis, systemInfo]);

  return (
    <DashboardLayout
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      apiHealth={apiHealth}
      systemInfo={systemInfo}
      systemStatus={overview?.processing_status || 'IDLE'}
    >
      {bootError && (
        <div className="mb-4 border border-cg-red/70 bg-cg-red/10 px-4 py-3 font-mono text-xs text-cg-red flex flex-wrap items-center justify-between gap-2">
          <span>{bootError}</span>
          <button
            type="button"
            onClick={refreshAll}
            className="px-3 py-1 border border-cg-red text-cg-red hover:bg-cg-red hover:text-cg-bg transition-colors uppercase text-[10px]"
          >
            Retry
          </button>
        </div>
      )}

      {activeTab === 'overview' && (
        <OverviewPage
          overview={overview}
          systemInfo={systemInfo}
          busy={analyzing}
          onQuickAnalyze={handleQuickAnalyze}
          onNavigateAnalysis={() => setActiveTab('analysis')}
          onOpenAnalysis={handleOpenAnalysis}
        />
      )}

      {activeTab === 'analysis' && (
        <LogAnalysisPage
          datasets={datasets}
          onDatasetsChanged={handleDatasetsChanged}
          currentAnalysis={currentAnalysis}
          onRunAnalysis={handleRunAnalysis}
          onAnalysisNotFound={handleAnalysisNotFound}
          analyzing={analyzing}
          defaultRules={systemInfo?.default_rules}
          mpiStatus={systemInfo?.mpi_status}
        />
      )}

      {activeTab === 'nodes' && <DistributedNodesPage />}

      {activeTab === 'performance' && (
        <PerformancePage
          datasets={datasets}
          systemInfo={systemInfo}
          onBenchmarkComplete={refreshAll}
        />
      )}

      {activeTab === 'intelligence' && <ThreatIntelligencePage />}
      {activeTab === 'ai' && <AIIntelligencePage datasets={datasets} />}

      {activeTab === 'reports' && <ReportsPage />}

      {activeTab === 'settings' && <SettingsPage onSettingsUpdated={refreshAll} />}
    </DashboardLayout>
  );
}
