import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Upload,
  Play,
  FileText,
  RefreshCw,
  AlertTriangle,
  SlidersHorizontal,
  Sparkles,
  Cpu,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';
import ProgressBar from '../components/ProgressBar.jsx';
import ThreatTable from '../components/ThreatTable.jsx';
import {
  uploadDatasetFile,
  generateSampleDataset,
  fetchFilteredThreats,
  extractApiError,
} from '../services/api.js';

function formatBytes(bytes) {
  if (!bytes && bytes !== 0) return '--';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function LogAnalysisPage({
  datasets,
  onDatasetsChanged,
  currentAnalysis,
  onRunAnalysis,
  onAnalysisNotFound,
  analyzing,
  defaultRules,
  mpiStatus,
}) {
  const fileInputRef = useRef(null);
  const filterSeqRef = useRef(0);
  const [selectedDatasetId, setSelectedDatasetId] = useState('');
  const [executionMode, setExecutionMode] = useState('sequential');
  const [workerCount, setWorkerCount] = useState(4);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [generating, setGenerating] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  const [rules, setRules] = useState({
    failed_login_threshold: defaultRules?.failed_login_threshold ?? 5,
    window_minutes: defaultRules?.window_minutes ?? 5,
    burst_threshold: defaultRules?.burst_threshold ?? 15,
    compromise_after_failures: defaultRules?.compromise_after_failures ?? 3,
  });

  const [filters, setFilters] = useState({
    severity: 'ALL',
    eventType: 'ALL',
    ip: '',
    search: '',
  });
  const [filteredThreats, setFilteredThreats] = useState([]);
  const [filtering, setFiltering] = useState(false);

  const mpiAvailable = Boolean(mpiStatus?.available);

  useEffect(() => {
    if (defaultRules) {
      setRules({
        failed_login_threshold: defaultRules.failed_login_threshold,
        window_minutes: defaultRules.window_minutes,
        burst_threshold: defaultRules.burst_threshold,
        compromise_after_failures: defaultRules.compromise_after_failures,
      });
    }
  }, [defaultRules]);

  useEffect(() => {
    if (!selectedDatasetId && datasets.length > 0) {
      setSelectedDatasetId(datasets[0].dataset_id);
    }
  }, [datasets, selectedDatasetId]);

  const selectedDataset = useMemo(
    () => datasets.find((d) => d.dataset_id === selectedDatasetId) || null,
    [datasets, selectedDatasetId]
  );

  const availableEventTypes = useMemo(() => {
    if (!currentAnalysis?.threats) return [];
    return Array.from(new Set(currentAnalysis.threats.map((t) => t.event_type))).sort();
  }, [currentAnalysis]);

  useEffect(() => {
    const activeId = currentAnalysis?.analysis_id;
    if (!activeId) {
      setFilteredThreats([]);
      setFiltering(false);
      return undefined;
    }

    const hasActiveFilters =
      filters.severity !== 'ALL' ||
      filters.eventType !== 'ALL' ||
      Boolean(filters.ip.trim()) ||
      Boolean(filters.search.trim());

    // When no filters are active and threats are already present on the completed run,
    // display them immediately without an extra network round-trip.
    if (!hasActiveFilters && Array.isArray(currentAnalysis?.threats)) {
      setFilteredThreats(currentAnalysis.threats);
      setFiltering(false);
      return undefined;
    }

    const seq = ++filterSeqRef.current;
    const controller = new AbortController();

    const runFilter = async () => {
      setFiltering(true);
      try {
        const res = await fetchFilteredThreats(
          activeId,
          {
            severity: filters.severity,
            event_type: filters.eventType,
            ip: filters.ip,
            search: filters.search,
          },
          controller.signal
        );
        if (seq === filterSeqRef.current && !controller.signal.aborted) {
          setFilteredThreats(res.threats);
        }
      } catch (err) {
        if (controller.signal.aborted || err?.code === 'ERR_CANCELED') {
          return;
        }
        if (seq === filterSeqRef.current) {
          if (err?.response?.status === 404) {
            setFilteredThreats([]);
            setErrorMsg(
              `Analysis '${activeId}' is no longer available on the server. Run a new analysis or select another run.`
            );
            if (onAnalysisNotFound) {
              onAnalysisNotFound(activeId);
            }
          } else {
            setErrorMsg(extractApiError(err));
          }
        }
      } finally {
        if (seq === filterSeqRef.current && !controller.signal.aborted) {
          setFiltering(false);
        }
      }
    };

    const timer = setTimeout(runFilter, 120);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [currentAnalysis, filters, onAnalysisNotFound]);

  const handleFileUpload = async (file) => {
    if (!file) return;
    setErrorMsg('');
    setSuccessMsg('');
    setUploading(true);
    setUploadProgress(0);

    try {
      const dataset = await uploadDatasetFile(file, setUploadProgress);
      await onDatasetsChanged();
      setSelectedDatasetId(dataset.dataset_id);
      setSuccessMsg(
        `Uploaded ${dataset.filename} — parsed ${dataset.preview_stats?.parsed_records?.toLocaleString() ?? 0} valid records.`
      );
    } catch (err) {
      setErrorMsg(extractApiError(err));
    } finally {
      setUploading(false);
      setUploadProgress(0);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      handleFileUpload(file);
    }
  };

  const handleGenerateSample = async (format) => {
    setErrorMsg('');
    setSuccessMsg('');
    setGenerating(true);
    try {
      const dataset = await generateSampleDataset({
        format,
        records: format === 'csv' ? 10000 : 2000,
      });
      await onDatasetsChanged();
      setSelectedDatasetId(dataset.dataset_id);
      setSuccessMsg(
        `Generated synthetic dataset ${dataset.filename} (${dataset.preview_stats?.parsed_records?.toLocaleString()} records).`
      );
    } catch (err) {
      setErrorMsg(extractApiError(err));
    } finally {
      setGenerating(false);
    }
  };

  const handleStartAnalysis = async () => {
    if (!selectedDatasetId) {
      setErrorMsg('Select or upload a log dataset first.');
      return;
    }
    // Invalidate any in-flight filter request from a prior run before starting
    filterSeqRef.current += 1;
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const result = await onRunAnalysis({
        datasetId: selectedDatasetId,
        mode: executionMode,
        workers: workerCount,
        rules,
      });
      setFilters({ severity: 'ALL', eventType: 'ALL', ip: '', search: '' });
      setErrorMsg('');
      setSuccessMsg(
        `Completed ${result.analysis_id} [${result.mode.toUpperCase()} / ${result.workers_used} ${result.worker_unit || 'workers'}] in ${result.performance.execution_time_ms.toFixed(2)} ms — ${result.summary.total_threats} threat(s) flagged.`
      );
    } catch (err) {
      setErrorMsg(extractApiError(err));
    }
  };

  const modeOptions = [
    { id: 'sequential', label: 'Sequential', sub: '1 process baseline', disabled: false },
    { id: 'multiprocessing', label: 'Multiprocessing', sub: 'ProcessPoolExecutor', disabled: false },
    { id: 'distributed', label: 'TCP / JSON-RPC', sub: 'Socket worker servers', disabled: false },
    {
      id: 'mpi',
      label: 'MPI (mpi4py)',
      sub: mpiAvailable ? 'Scatter/Gather/Reduce' : 'Unavailable on host',
      disabled: !mpiAvailable,
    },
  ];

  const topIps = currentAnalysis?.top_ips || [];
  const maxIpEvents = Math.max(...topIps.map((ip) => ip.total_events), 1);

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div className="border border-cg-red/70 bg-cg-red/10 px-4 py-3 flex items-center gap-3 font-mono text-xs text-cg-red">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}
      {successMsg && (
        <div className="border border-cg-lime/60 bg-cg-lime/10 px-4 py-3 font-mono text-xs text-cg-lime">
          {successMsg}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Upload & Dataset Registry */}
        <div className="xl:col-span-7 cg-panel p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-cg-border">
            <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
              1. Log File Ingestion (CSV / TXT)
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={generating}
                onClick={() => handleGenerateSample('csv')}
                className="px-2.5 py-1 border border-cg-border bg-cg-elevated font-mono text-[10px] uppercase tracking-[0.1em] text-cg-emerald hover:border-cg-emerald transition-colors inline-flex items-center gap-1 disabled:opacity-50"
              >
                <Sparkles className="w-3 h-3" />
                <span>+10K CSV</span>
              </button>
              <button
                type="button"
                disabled={generating}
                onClick={() => handleGenerateSample('txt')}
                className="px-2.5 py-1 border border-cg-border bg-cg-elevated font-mono text-[10px] uppercase tracking-[0.1em] text-cg-muted hover:border-cg-lime hover:text-cg-lime transition-colors inline-flex items-center gap-1 disabled:opacity-50"
              >
                <Sparkles className="w-3 h-3" />
                <span>+2K TXT</span>
              </button>
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`border border-dashed p-6 text-center cursor-pointer transition-colors ${
              dragActive
                ? 'border-cg-lime bg-cg-lime/10'
                : 'border-cg-borderBright bg-cg-bg/70 hover:border-cg-lime/70'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,.txt"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleFileUpload(f);
                e.target.value = '';
              }}
            />
            <Upload className="w-6 h-6 text-cg-lime mx-auto mb-2" strokeWidth={1.75} />
            <div className="font-mono text-xs text-cg-text">
              DROP SECURITY LOG FILE OR CLICK TO BROWSE
            </div>
            <div className="font-mono text-[10px] text-cg-dim mt-1">
              Supported: .CSV (structured columns) and .TXT (OpenSSH syslog / key=value) // Max 25 MB
            </div>
          </div>

          {uploading && (
            <ProgressBar
              label="Uploading & validating log file"
              value={uploadProgress}
              rightText={`${uploadProgress}%`}
              tone="lime"
            />
          )}

          <div>
            <div className="font-mono text-[10px] uppercase tracking-[0.12em] text-cg-dim mb-2">
              Registered Datasets ({datasets.length})
            </div>
            <div className="border border-cg-border divide-y divide-cg-border max-h-52 overflow-y-auto">
              {datasets.map((ds) => {
                const isSelected = ds.dataset_id === selectedDatasetId;
                return (
                  <button
                    key={ds.dataset_id}
                    type="button"
                    onClick={() => setSelectedDatasetId(ds.dataset_id)}
                    className={`w-full px-3 py-2.5 text-left flex items-center justify-between gap-3 transition-colors ${
                      isSelected
                        ? 'bg-cg-lime/10 border-l-2 border-l-cg-lime'
                        : 'bg-cg-bg/40 hover:bg-cg-elevated'
                    }`}
                  >
                    <div className="min-w-0 flex items-center gap-2.5">
                      <FileText
                        className={`w-4 h-4 shrink-0 ${
                          isSelected ? 'text-cg-lime' : 'text-cg-muted'
                        }`}
                      />
                      <div className="min-w-0">
                        <div className="font-mono text-xs text-cg-text truncate">{ds.filename}</div>
                        <div className="font-mono text-[10px] text-cg-dim">
                          {ds.file_format} // {formatBytes(ds.size_bytes)} //{' '}
                          {ds.preview_stats?.parsed_records?.toLocaleString() ?? '--'} records
                        </div>
                      </div>
                    </div>
                    <StatusBadge
                      label={ds.is_sample ? 'SAMPLE' : 'UPLOAD'}
                      variant={ds.is_sample ? 'SAMPLE' : 'UPLOAD'}
                    />
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Execution Mode + Rules + Trigger */}
        <div className="xl:col-span-5 cg-panel p-4 flex flex-col justify-between gap-4">
          <div className="space-y-4">
            <div className="pb-3 border-b border-cg-border flex items-center gap-2 font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
              <SlidersHorizontal className="w-3.5 h-3.5 text-cg-lime" />
              <span>2. Engine, Mode & Rules</span>
            </div>

            {selectedDataset && (
              <div className="bg-cg-bg border border-cg-border p-2.5 font-mono text-[11px] flex items-center justify-between gap-2">
                <span className="text-cg-lime truncate">{selectedDataset.filename}</span>
                <span className="text-cg-dim shrink-0">
                  {selectedDataset.preview_stats?.parsed_records?.toLocaleString() ?? '--'} rows /{' '}
                  {selectedDataset.preview_stats?.unique_ips ?? '--'} IPs
                </span>
              </div>
            )}

            {/* Processing Mode Selector */}
            <div>
              <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1.5 flex items-center gap-1.5">
                <Cpu className="w-3 h-3 text-cg-lime" />
                <span>Processing Mode</span>
              </div>
              <div className="grid grid-cols-2 gap-2">
                {modeOptions.map((opt) => {
                  const isActive = executionMode === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      disabled={opt.disabled}
                      title={opt.disabled ? mpiStatus?.error || 'MPI unavailable' : opt.sub}
                      onClick={() => setExecutionMode(opt.id)}
                      className={`p-2 border text-left font-mono transition-colors ${
                        opt.disabled
                          ? 'border-cg-border bg-cg-bg/40 text-cg-dim opacity-50 cursor-not-allowed'
                          : isActive
                          ? 'border-cg-lime bg-cg-lime/10 text-cg-lime'
                          : 'border-cg-border bg-cg-bg text-cg-muted hover:border-cg-borderBright hover:text-cg-text'
                      }`}
                    >
                      <div className="text-[11px] font-semibold">{opt.label}</div>
                      <div className="text-[9px] text-cg-dim truncate">{opt.sub}</div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Worker / Rank Count Selector (non-sequential) */}
            {executionMode !== 'sequential' && (
              <div className="flex items-center justify-between gap-3 bg-cg-bg border border-cg-border px-3 py-2 font-mono text-[11px]">
                <span className="text-cg-muted uppercase">
                  {executionMode === 'mpi' ? 'MPI Ranks' : 'Workers'}
                </span>
                <div className="flex gap-1.5">
                  {[2, 4, 6].map((cnt) => (
                    <button
                      key={cnt}
                      type="button"
                      onClick={() => setWorkerCount(cnt)}
                      className={`px-2.5 py-1 border text-[11px] font-semibold ${
                        workerCount === cnt
                          ? 'border-cg-lime bg-cg-lime text-cg-bg'
                          : 'border-cg-border text-cg-muted hover:border-cg-lime'
                      }`}
                    >
                      {cnt}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Configurable Detection Rules */}
            <div className="grid grid-cols-2 gap-2.5 font-mono">
              <label className="block">
                <span className="text-[10px] uppercase text-cg-muted">Failed Threshold</span>
                <input
                  type="number"
                  min={2}
                  max={1000}
                  value={rules.failed_login_threshold}
                  onChange={(e) =>
                    setRules({ ...rules, failed_login_threshold: Number(e.target.value) })
                  }
                  className="mt-1 w-full bg-cg-bg border border-cg-border px-2 py-1.5 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
                />
              </label>
              <label className="block">
                <span className="text-[10px] uppercase text-cg-muted">Window (Min)</span>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={rules.window_minutes}
                  onChange={(e) => setRules({ ...rules, window_minutes: Number(e.target.value) })}
                  className="mt-1 w-full bg-cg-bg border border-cg-border px-2 py-1.5 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
                />
              </label>
              <label className="block">
                <span className="text-[10px] uppercase text-cg-muted">Burst Threshold</span>
                <input
                  type="number"
                  min={3}
                  max={5000}
                  value={rules.burst_threshold}
                  onChange={(e) => setRules({ ...rules, burst_threshold: Number(e.target.value) })}
                  className="mt-1 w-full bg-cg-bg border border-cg-border px-2 py-1.5 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
                />
              </label>
              <label className="block">
                <span className="text-[10px] uppercase text-cg-muted">Compromise Fails</span>
                <input
                  type="number"
                  min={1}
                  max={500}
                  value={rules.compromise_after_failures}
                  onChange={(e) =>
                    setRules({ ...rules, compromise_after_failures: Number(e.target.value) })
                  }
                  className="mt-1 w-full bg-cg-bg border border-cg-border px-2 py-1.5 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
                />
              </label>
            </div>
          </div>

          <div className="space-y-3 pt-2 border-t border-cg-border">
            {analyzing && (
              <ProgressBar
                label={`Executing ${executionMode} analysis`}
                value={100}
                rightText="RUNNING"
                tone="amber"
              />
            )}
            <button
              type="button"
              disabled={analyzing || !selectedDatasetId}
              onClick={handleStartAnalysis}
              className="w-full py-3 bg-cg-lime text-cg-bg font-mono text-xs font-bold uppercase tracking-[0.14em] hover:bg-cg-limeDim transition-colors disabled:opacity-40 inline-flex items-center justify-center gap-2"
            >
              {analyzing ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" />
                  <span>RUNNING {executionMode.toUpperCase()}...</span>
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 fill-current" />
                  <span>
                    RUN {executionMode.toUpperCase()}
                    {executionMode !== 'sequential' ? ` (${workerCount})` : ''}
                  </span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Results Summary Strip */}
      {currentAnalysis && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
            <div className="cg-panel p-3 font-mono">
              <div className="text-[10px] text-cg-dim uppercase">Run / Mode</div>
              <div className="text-xs text-cg-lime font-semibold mt-1 truncate">
                {currentAnalysis.analysis_id}
              </div>
              <div className="text-[10px] text-cg-muted uppercase">
                {currentAnalysis.mode} ({currentAnalysis.workers_used})
              </div>
            </div>
            <div className="cg-panel p-3 font-mono">
              <div className="text-[10px] text-cg-dim uppercase">Records Parsed</div>
              <div className="text-sm text-cg-text font-semibold mt-1">
                {currentAnalysis.summary.total_records.toLocaleString()}
              </div>
            </div>
            <div className="cg-panel p-3 font-mono">
              <div className="text-[10px] text-cg-dim uppercase">Threats Flagged</div>
              <div className="text-sm text-cg-red font-semibold mt-1">
                {currentAnalysis.summary.total_threats}
              </div>
            </div>
            <div className="cg-panel p-3 font-mono">
              <div className="text-[10px] text-cg-dim uppercase">Total Exec Time</div>
              <div className="text-sm text-cg-amber font-semibold mt-1">
                {currentAnalysis.performance.execution_time_ms.toFixed(2)} ms
              </div>
            </div>
            <div className="cg-panel p-3 font-mono">
              <div className="text-[10px] text-cg-dim uppercase">Throughput</div>
              <div className="text-sm text-cg-lime font-semibold mt-1">
                {currentAnalysis.performance.throughput_rps.toLocaleString()} r/s
              </div>
            </div>
            <div className="cg-panel p-3 font-mono">
              <div className="text-[10px] text-cg-dim uppercase">Speedup vs Seq</div>
              <div className="text-sm text-cg-emerald font-semibold mt-1">
                {currentAnalysis.performance.speedup != null
                  ? `${currentAnalysis.performance.speedup.toFixed(2)}x`
                  : 'N/A'}
              </div>
            </div>
          </div>

          {topIps.length > 0 && (
            <div className="cg-panel p-4">
              <div className="pb-3 mb-3 border-b border-cg-border flex items-center justify-between">
                <span className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
                  Top Active / Suspicious Source IPs
                </span>
                <span className="font-mono text-[10px] text-cg-dim">
                  CLICK AN IP TO FILTER TABLE
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {topIps.slice(0, 8).map((ipRow) => (
                  <button
                    key={ipRow.source_ip}
                    type="button"
                    onClick={() =>
                      setFilters((prev) => ({
                        ...prev,
                        ip: prev.ip === ipRow.source_ip ? '' : ipRow.source_ip,
                      }))
                    }
                    className={`text-left border p-2.5 transition-colors ${
                      filters.ip === ipRow.source_ip
                        ? 'border-cg-lime bg-cg-lime/10'
                        : 'border-cg-border bg-cg-bg/60 hover:border-cg-borderBright'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1.5 font-mono text-xs">
                      <span className="text-cg-lime font-semibold">{ipRow.source_ip}</span>
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] text-cg-muted">
                          {ipRow.failed_events} failed / {ipRow.total_events} total
                        </span>
                        {ipRow.threat_count > 0 && (
                          <StatusBadge label={ipRow.max_severity} variant={ipRow.max_severity} />
                        )}
                      </div>
                    </div>
                    <ProgressBar
                      value={(ipRow.total_events / maxIpEvents) * 100}
                      tone={ipRow.threat_count > 0 ? 'red' : 'emerald'}
                      height="h-1.5"
                    />
                  </button>
                ))}
              </div>
            </div>
          )}

          <ThreatTable
            threats={filteredThreats}
            totalCount={currentAnalysis.summary.total_threats}
            filters={filters}
            onFilterChange={setFilters}
            eventTypes={availableEventTypes}
            loading={filtering}
          />
        </>
      )}
    </div>
  );
}
