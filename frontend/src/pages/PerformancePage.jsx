import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  AreaChart, Area,
} from 'recharts';
import { Play, RefreshCw, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';
import { fetchPerformance, fetchWorkersStatus, fetchResourceMetrics, runMLBenchmark, runBenchmark, extractApiError } from '../services/api.js';

function BenchTooltip({ active, payload, label, unit = '' }) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="bg-cg-bg border border-cg-lime/70 px-3 py-2 font-mono text-[11px]">
      <div className="text-cg-lime font-semibold border-b border-cg-border pb-1 mb-1">
        {label}
      </div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="flex items-center justify-between gap-4">
          <span className="text-cg-muted">{entry.name}:</span>
          <span style={{ color: entry.color }} className="font-semibold">
            {entry.value} {unit}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function PerformancePage({ datasets, systemInfo, onBenchmarkComplete }) {
  const [selectedDatasetId, setSelectedDatasetId] = useState('');
  const [mpWorkers, setMpWorkers] = useState([2, 4, 6]);
  const [includeSocket, setIncludeSocket] = useState(true);
  const [socketWorkers, setSocketWorkers] = useState(4);
  const [includeMpi, setIncludeMpi] = useState(false);
  const [mpiRanks, setMpiRanks] = useState(4);

  const [perfData, setPerfData] = useState(null);
  const [workerBars, setWorkerBars] = useState([]);
  const [running, setRunning] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [resource, setResource] = useState(null);
  const [resourceHistory, setResourceHistory] = useState([]);
  const [timeRange, setTimeRange] = useState('all');
  const [mlBenchmark, setMlBenchmark] = useState(null);
  const [mlRunning, setMlRunning] = useState(false);

  const mpiAvailable = Boolean(perfData?.mpi_status?.available ?? systemInfo?.mpi_status?.available);
  const mpiReason = perfData?.mpi_status?.error ?? systemInfo?.mpi_status?.error;

  useEffect(() => {
    if (mpiAvailable) {
      setIncludeMpi(true);
    }
  }, [mpiAvailable]);

  useEffect(() => {
    if (!selectedDatasetId && datasets.length > 0) {
      const benchDs = datasets.find((d) => d.dataset_id === 'BENCH-CSV-20K');
      setSelectedDatasetId(benchDs ? benchDs.dataset_id : datasets[0].dataset_id);
    }
  }, [datasets, selectedDatasetId]);

  const loadPerformance = useCallback(async () => {
    try {
      const [data, workerSnap] = await Promise.all([
        fetchPerformance(),
        fetchWorkersStatus(),
      ]);
      setPerfData(data);
      setWorkerBars(
        (workerSnap?.workers || []).map((w) => ({
          label: w.label || w.worker_id,
          records_processed: w.records_processed || 0,
          processing_ms: w.processing_ms || 0,
        }))
      );
    } catch (err) {
      setErrorMsg(extractApiError(err));
    }
  }, []);

  useEffect(() => {
    loadPerformance();
  }, [loadPerformance]);

  useEffect(() => {
    let active = true;
    const sample = async () => {
      try {
        const snapshot = await fetchResourceMetrics();
        if (!active || !snapshot?.available) return;
        setResource(snapshot);
        setResourceHistory((old) => [...old, { time: new Date(snapshot.captured_at).toLocaleTimeString(), cpu: snapshot.cpu_percent, memory: snapshot.memory_percent }].slice(-40));
      } catch { /* resource monitoring is optional; keep benchmark data available */ }
    };
    sample();
    const timer = window.setInterval(sample, 3000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  const toggleMpWorker = (count) => {
    setMpWorkers((prev) => {
      if (prev.includes(count)) {
        return prev.length > 1 ? prev.filter((c) => c !== count) : prev;
      }
      return [...prev, count].sort((a, b) => a - b);
    });
  };

  const handleRunBenchmark = async () => {
    if (!selectedDatasetId) return;
    setRunning(true);
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const benchmark = await runBenchmark({
        datasetId: selectedDatasetId,
        mpWorkers,
        socketWorkers,
        includeSocket,
        includeMpi: mpiAvailable && includeMpi,
        mpiRanks,
        rules: systemInfo?.default_rules,
      });
      await loadPerformance();
      if (onBenchmarkComplete) {
        onBenchmarkComplete();
      }
      setSuccessMsg(
        `Benchmark ${benchmark.benchmark_id} finished on ${benchmark.dataset_size.toLocaleString()} records. Fastest: ${benchmark.fastest_mode}. Consistent: ${benchmark.all_consistent ? 'YES' : 'NO'}.`
      );
    } catch (err) {
      setErrorMsg(extractApiError(err));
    } finally {
      setRunning(false);
    }
  };

  const handleMLBenchmark = async () => {
    if (!selectedDatasetId) return;
    setMlRunning(true); setErrorMsg('');
    try { setMlBenchmark(await runMLBenchmark(selectedDatasetId)); }
    catch (err) { setErrorMsg(extractApiError(err)); }
    finally { setMlRunning(false); }
  };

  const latest = perfData?.latest_benchmark || null;
  const rows = useMemo(() => latest?.results || [], [latest]);
  const history = useMemo(() => {
    const all = perfData?.benchmark_history || [];
    if (timeRange === 'all') return all;
    const cutoff = Date.now() - (timeRange === '1h' ? 3600000 : timeRange === '24h' ? 86400000 : 7 * 86400000);
    return all.filter((item) => new Date(item.executed_at).getTime() >= cutoff);
  }, [perfData, timeRange]);

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div className="border border-cg-red/70 bg-cg-red/10 px-4 py-3 flex items-center gap-2 font-mono text-xs text-cg-red">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}
      {successMsg && (
        <div className="border border-cg-lime/60 bg-cg-lime/10 px-4 py-3 flex items-center gap-2 font-mono text-xs text-cg-lime">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Benchmark Configuration Console */}
      <div className="cg-panel p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-cg-border">
          <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
            Benchmark Configuration (Identical Dataset & Rules)
          </div>
          <span className="font-mono text-[10px] text-cg-dim">
            REAL time.perf_counter() MEASUREMENTS ONLY
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 font-mono">
          {/* Dataset Selector */}
          <div className="lg:col-span-4">
            <label className="block text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1.5">
              Dataset
            </label>
            <select
              value={selectedDatasetId}
              onChange={(e) => setSelectedDatasetId(e.target.value)}
              className="w-full bg-cg-bg border border-cg-border px-2.5 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            >
              {datasets.map((ds) => (
                <option key={ds.dataset_id} value={ds.dataset_id}>
                  {ds.filename} ({ds.preview_stats?.parsed_records?.toLocaleString() ?? '?'} rows)
                </option>
              ))}
            </select>
          </div>

          {/* Multiprocessing Workers */}
          <div className="lg:col-span-3">
            <div className="text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1.5">
              Multiprocessing Workers
            </div>
            <div className="flex gap-2">
              {[2, 4, 6].map((cnt) => {
                const active = mpWorkers.includes(cnt);
                return (
                  <button
                    key={cnt}
                    type="button"
                    onClick={() => toggleMpWorker(cnt)}
                    className={`flex-1 py-2 border text-xs font-semibold transition-colors ${
                      active
                        ? 'border-cg-lime bg-cg-lime/15 text-cg-lime'
                        : 'border-cg-border bg-cg-bg text-cg-dim hover:text-cg-text'
                    }`}
                  >
                    {cnt}W
                  </button>
                );
              })}
            </div>
          </div>

          {/* TCP/RPC Workers */}
          <div className="lg:col-span-2">
            <div className="flex items-center justify-between text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1.5">
              <span>TCP/RPC</span>
              <input
                type="checkbox"
                checked={includeSocket}
                onChange={(e) => setIncludeSocket(e.target.checked)}
                className="accent-lime-400"
              />
            </div>
            <select
              disabled={!includeSocket}
              value={socketWorkers}
              onChange={(e) => setSocketWorkers(Number(e.target.value))}
              className="w-full bg-cg-bg border border-cg-border px-2.5 py-2 text-xs text-cg-text disabled:opacity-40 focus:outline-none focus:border-cg-lime"
            >
              {[2, 4, 6].map((cnt) => (
                <option key={cnt} value={cnt}>
                  {cnt} Socket Workers
                </option>
              ))}
            </select>
          </div>

          {/* MPI Ranks */}
          <div className="lg:col-span-3">
            <div className="flex items-center justify-between text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1.5">
              <span>MPI Ranks ({mpiAvailable ? 'READY' : 'N/A'})</span>
              <input
                type="checkbox"
                disabled={!mpiAvailable}
                checked={mpiAvailable && includeMpi}
                onChange={(e) => setIncludeMpi(e.target.checked)}
                className="accent-lime-400 disabled:opacity-40"
              />
            </div>
            <select
              disabled={!mpiAvailable || !includeMpi}
              value={mpiRanks}
              onChange={(e) => setMpiRanks(Number(e.target.value))}
              title={mpiAvailable ? 'MPI communicator size' : mpiReason || 'MPI unavailable'}
              className="w-full bg-cg-bg border border-cg-border px-2.5 py-2 text-xs text-cg-text disabled:opacity-40 focus:outline-none focus:border-cg-lime"
            >
              {[2, 4, 6].map((cnt) => (
                <option key={cnt} value={cnt}>
                  {cnt} MPI Ranks
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-cg-border">
          <div className="font-mono text-[10px] text-cg-dim max-w-2xl flex items-start gap-1.5">
            <Info className="w-3.5 h-3.5 text-cg-emerald shrink-0 mt-0.5" />
            <span>
              Speedup = T_seq / T_parallel &nbsp;|&nbsp; Efficiency = (Speedup / Workers) × 100
              &nbsp;|&nbsp; Throughput = Records / Time(s). Local workers share physical CPU
              cores and memory.
            </span>
          </div>
          <button
            type="button"
            disabled={running || !selectedDatasetId}
            onClick={handleRunBenchmark}
            className="px-5 py-2.5 bg-cg-lime text-cg-bg font-mono text-xs font-bold uppercase tracking-[0.14em] hover:bg-cg-limeDim transition-colors disabled:opacity-50 inline-flex items-center gap-2 shrink-0"
          >
            {running ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>BENCHMARKING...</span>
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                <span>RUN BENCHMARK SUITE</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Empty State */}
      {!latest ? (
        <div className="cg-panel p-10 text-center font-mono text-xs text-cg-dim">
          NO BENCHMARK RUNS RECORDED YET // SELECT A DATASET (RECOMMENDED: benchmark_auth_logs_20k.csv) AND CLICK RUN BENCHMARK SUITE
        </div>
      ) : (
        <>
          {/* Summary Strip */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono">
            <div className="cg-panel p-3">
              <div className="text-[10px] text-cg-dim uppercase">Dataset Size</div>
              <div className="text-lg text-cg-text font-semibold mt-1">
                {latest.dataset_size.toLocaleString()}
              </div>
            </div>
            <div className="cg-panel p-3">
              <div className="text-[10px] text-cg-dim uppercase">Baseline (T_seq)</div>
              <div className="text-lg text-cg-amber font-semibold mt-1">
                {latest.baseline_time_ms.toFixed(1)} ms
              </div>
            </div>
            <div className="cg-panel p-3">
              <div className="text-[10px] text-cg-dim uppercase">Fastest Mode</div>
              <div className="text-lg text-cg-lime font-semibold mt-1 truncate">
                {latest.fastest_mode}
              </div>
            </div>
            <div className="cg-panel p-3">
              <div className="text-[10px] text-cg-dim uppercase">Detection Consistency</div>
              <div className="mt-1.5">
                <StatusBadge
                  label={latest.all_consistent ? '100% MATCH' : 'MISMATCH'}
                  variant={latest.all_consistent ? 'COMPLETED' : 'ERROR'}
                />
              </div>
            </div>
          </div>

          {/* 4 Real Comparison Charts */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Execution Time */}
            <div className="cg-panel p-4">
              <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text pb-2 mb-3 border-b border-cg-border">
                Execution Time Comparison (ms) — Lower Is Better
              </div>
              <div className="h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart isAnimationActive data={rows} margin={{ top: 8, right: 12, left: -6, bottom: 18 }}>
                    <CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                      angle={-15}
                      textAnchor="end"
                      interval={0}
                    />
                    <YAxis tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }} />
                    <Tooltip content={<BenchTooltip unit="ms" />} />
                    <Bar isAnimationActive animationDuration={900} dataKey="execution_time_ms" name="Exec Time" fill="#f59e0b" maxBarSize={44} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Speedup */}
            <div className="cg-panel p-4">
              <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text pb-2 mb-3 border-b border-cg-border">
                Speedup (T_seq / T_parallel) — Higher Is Better
              </div>
              <div className="h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart isAnimationActive data={rows} margin={{ top: 8, right: 12, left: -12, bottom: 18 }}>
                    <CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                      angle={-15}
                      textAnchor="end"
                      interval={0}
                    />
                    <YAxis tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }} />
                    <Tooltip content={<BenchTooltip unit="x" />} />
                    <ReferenceLine y={1} stroke="#4f5c56" strokeDasharray="4 4" />
                    <Line
                      isAnimationActive
                      animationDuration={1100}
                      type="monotone"
                      dataKey="speedup"
                      name="Speedup"
                      stroke="#a3ff12"
                      strokeWidth={2}
                      dot={{ r: 4, fill: '#a3ff12', stroke: '#060807', strokeWidth: 1 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Efficiency */}
            <div className="cg-panel p-4">
              <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text pb-2 mb-3 border-b border-cg-border">
                Parallel Efficiency (%)
              </div>
              <div className="h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart isAnimationActive data={rows} margin={{ top: 8, right: 12, left: -12, bottom: 18 }}>
                    <CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                      angle={-15}
                      textAnchor="end"
                      interval={0}
                    />
                    <YAxis tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }} />
                    <Tooltip content={<BenchTooltip unit="%" />} />
                    <Bar isAnimationActive animationDuration={900} dataKey="efficiency_pct" name="Efficiency" fill="#10b981" maxBarSize={44} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Throughput */}
            <div className="cg-panel p-4">
              <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text pb-2 mb-3 border-b border-cg-border">
                Throughput (records / sec)
              </div>
              <div className="h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart isAnimationActive data={rows} margin={{ top: 8, right: 12, left: 4, bottom: 18 }}>
                    <CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                      angle={-15}
                      textAnchor="end"
                      interval={0}
                    />
                    <YAxis tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }} />
                    <Tooltip content={<BenchTooltip unit="r/s" />} />
                    <Bar isAnimationActive animationDuration={900} dataKey="throughput_rps" name="Throughput" fill="#a3ff12" maxBarSize={44} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* 5th Chart: Records Processed Per Worker (Live Coordinator Data) */}
          <div className="cg-panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 mb-3 border-b border-cg-border">
              <span className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
                Records Processed Per Worker (Latest Distributed Run)
              </span>
              <span className="font-mono text-[10px] text-cg-dim">
                IP-GROUPED LPT LOAD BALANCING
              </span>
            </div>
            {workerBars.some((w) => w.records_processed > 0) ? (
              <div className="h-[220px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={workerBars} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                    <CartesianGrid stroke="#1E2A22" strokeDasharray="2 4" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#84938A', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                    />
                    <YAxis tick={{ fill: '#84938A', fontSize: 10, fontFamily: 'JetBrains Mono' }} />
                    <Tooltip content={<BenchTooltip unit="rows" />} />
                    <Bar isAnimationActive animationDuration={900} dataKey="records_processed" name="Records" fill="#00B86B" maxBarSize={56} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="h-[140px] flex items-center justify-center border border-dashed border-cg-border font-mono text-xs text-cg-dim">
                NO WORKER LOAD DATA YET — RUN A PARALLEL, DISTRIBUTED, OR BENCHMARK JOB
              </div>
            )}
          </div>

          {/* Worker execution-time comparison */}
          <div className="cg-panel p-4">
            <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text pb-2 mb-3 border-b border-cg-border">Worker Execution Time // Measured Worker Telemetry</div>
            {workerBars.some((w) => w.processing_ms > 0) ? (
              <div className="h-[220px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart isAnimationActive data={workerBars} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                    <CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false}/>
                    <XAxis dataKey="label" tick={{ fill: '#7c8a83', fontSize: 10 }}/>
                    <YAxis tick={{ fill: '#7c8a83', fontSize: 10 }}/>
                    <Tooltip content={<BenchTooltip unit="ms"/>}/>
                    <Bar isAnimationActive animationDuration={900} dataKey="processing_ms" name="Worker processing" fill="#f59e0b" maxBarSize={48}/>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : <div className="text-xs text-cg-dim font-mono py-8 text-center">NO PER-WORKER TIMING REPORTED BY THE LATEST WORKER SNAPSHOT</div>}
          </div>

          {/* Actual host resource telemetry */}
          <div className="cg-panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 mb-3 border-b border-cg-border">
              <span className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">Live Host Resource Snapshot</span>
              <span className="font-mono text-[10px] text-cg-lime">{resource?.source || 'WAITING FOR PSUTIL'}</span>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3">
              {[['CPU', resource ? `${resource.cpu_percent}%` : 'N/A'], ['Memory', resource ? `${resource.memory_percent}%` : 'N/A'], ['Process RAM', resource ? `${resource.process_rss_mb} MB` : 'N/A'], ['System RAM', resource ? `${resource.memory_used_mb} / ${resource.memory_total_mb} MB` : 'N/A']].map(([label,value]) => <div key={label} className="bg-cg-bg border border-cg-border p-3"><div className="font-mono text-[10px] text-cg-dim uppercase">{label}</div><div className="font-mono text-sm text-cg-lime mt-1">{value}</div></div>)}
            </div>
            {resourceHistory.length > 1 ? <div className="h-[210px]"><ResponsiveContainer width="100%" height="100%"><AreaChart isAnimationActive data={resourceHistory}><CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false}/><XAxis dataKey="time" tick={{fill:'#7c8a83',fontSize:9}}/><YAxis domain={[0,100]} tick={{fill:'#7c8a83',fontSize:10}}/><Tooltip content={<BenchTooltip unit="%"/>}/><Area isAnimationActive animationDuration={700} type="monotone" dataKey="cpu" name="CPU" stroke="#a3ff12" fill="#a3ff12" fillOpacity={0.10}/><Area isAnimationActive animationDuration={900} type="monotone" dataKey="memory" name="Memory" stroke="#10b981" fill="#10b981" fillOpacity={0.10}/></AreaChart></ResponsiveContainer></div> : <div className="text-xs text-cg-dim font-mono py-5 text-center">COLLECTING REAL CPU / MEMORY SAMPLES EVERY 3 SECONDS</div>}
          </div>

          {/* Measured hybrid ML model timings */}
          <div className="cg-panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-3 border-b border-cg-border">
              <div><div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">Hybrid ML Model Performance</div><div className="text-[10px] text-cg-dim mt-1">Runs actual inference against the selected dataset; no generated timing values.</div></div>
              <button onClick={handleMLBenchmark} disabled={mlRunning || !selectedDatasetId} className="px-3 py-2 bg-cg-lime text-cg-bg font-mono text-[10px] font-bold disabled:opacity-50">{mlRunning?'MEASURING...':'MEASURE ML MODELS'}</button>
            </div>
            {mlBenchmark ? <><div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-3">{[['Dataset',mlBenchmark.dataset_name],['IPs scored',mlBenchmark.records_scored?.toLocaleString()],['Total inference',`${mlBenchmark.inference_time_ms} ms`],['Rows parsed',mlBenchmark.parsed_records?.toLocaleString()]].map(([k,v])=><div key={k} className="bg-cg-bg border border-cg-border p-2"><div className="text-[9px] text-cg-dim uppercase">{k}</div><div className="font-mono text-xs text-cg-lime mt-1">{v}</div></div>)}</div><div className="h-[220px"><ResponsiveContainer width="100%" height="100%"><BarChart isAnimationActive data={[{model:'Isolation Forest',ms:mlBenchmark.model_timings?.isolation_forest_ms||0},{model:'Local Outlier Factor',ms:mlBenchmark.model_timings?.local_outlier_factor_ms||0},{model:'Random Forest*',ms:mlBenchmark.model_timings?.random_forest_fit_and_inference_ms||0}]}><CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false}/><XAxis dataKey="model" tick={{fill:'#7c8a83',fontSize:9}}/><YAxis tick={{fill:'#7c8a83',fontSize:10}}/><Tooltip content={<BenchTooltip unit="ms"/>}/><Bar isAnimationActive animationDuration={1000} dataKey="ms" name="Measured model time" fill="#10b981" maxBarSize={56}/></BarChart></ResponsiveContainer></div><p className="text-[10px] text-cg-dim mt-2">{mlBenchmark.timing_note}</p></> : <div className="text-xs text-cg-dim font-mono py-5 text-center">CLICK MEASURE ML MODELS TO COLLECT REAL MODEL TIMINGS.</div>}
          </div>

          {/* Historical benchmark time range */}
          <div className="cg-panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-cg-border pb-3 mb-3">
              <span className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">Historical Benchmark Runs</span>
              <div className="flex gap-1">{[['1h','1 HOUR'],['24h','24 HOURS'],['7d','7 DAYS'],['all','ALL']].map(([value,label])=><button key={value} onClick={()=>setTimeRange(value)} className={`px-2.5 py-1 border text-[10px] font-mono transition-colors ${timeRange===value?'border-cg-lime text-cg-lime bg-cg-lime/10':'border-cg-border text-cg-dim hover:text-cg-text'}`}>{label}</button>)}</div>
            </div>
            {history.length ? <div className="overflow-x-auto"><table className="w-full text-left font-mono text-xs"><thead className="text-[10px] text-cg-dim uppercase"><tr><th className="py-2">Time</th><th>Dataset</th><th>Records</th><th>Fastest</th><th>Consistency</th></tr></thead><tbody>{history.map((item)=><tr key={item.benchmark_id} className="border-t border-cg-border"><td className="py-2">{new Date(item.executed_at).toLocaleString()}</td><td>{item.filename}</td><td>{item.dataset_size?.toLocaleString()}</td><td className="text-cg-lime">{item.fastest_mode}</td><td>{item.all_consistent?'MATCH':'MISMATCH'}</td></tr>)}</tbody></table></div> : <div className="text-xs text-cg-dim font-mono py-5 text-center">NO SAVED BENCHMARK RUNS IN THIS RANGE</div>}
          </div>

          {/* Results Data Table */}
          <div className="cg-panel">
            <div className="px-4 py-3 border-b border-cg-border flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
                Benchmark Results Table // {latest.benchmark_id}
              </span>
              <span className="font-mono text-[10px] text-cg-dim">
                BASELINE SIG: {latest.baseline_signature}
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b border-cg-border bg-cg-bg/70 text-[10px] uppercase tracking-[0.12em] text-cg-muted">
                    <th className="py-2.5 px-4">Mode</th>
                    <th className="py-2.5 px-3">Unit Count</th>
                    <th className="py-2.5 px-3 text-right">Records</th>
                    <th className="py-2.5 px-3 text-right">Threats</th>
                    <th className="py-2.5 px-3 text-right">Exec (ms)</th>
                    <th className="py-2.5 px-3 text-right">Speedup</th>
                    <th className="py-2.5 px-3 text-right">Efficiency</th>
                    <th className="py-2.5 px-3 text-right">Throughput</th>
                    <th className="py-2.5 px-4">Consistency</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr
                      key={row.label}
                      className="border-b border-cg-border hover:bg-cg-elevated/60"
                    >
                      <td className="py-2.5 px-4 text-cg-text font-semibold whitespace-nowrap">
                        {row.label}
                      </td>
                      <td className="py-2.5 px-3 text-cg-muted whitespace-nowrap">
                        {row.workers} {row.worker_unit}
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-text">
                        {row.records_processed.toLocaleString()}
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-red font-semibold">
                        {row.threats_detected}
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-amber">
                        {row.execution_time_ms.toFixed(2)}
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-lime font-semibold">
                        {row.speedup.toFixed(3)}x
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-emerald">
                        {row.efficiency_pct.toFixed(1)}%
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-text">
                        {row.throughput_rps.toLocaleString()} r/s
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusBadge
                          label={row.consistent ? 'MATCH' : 'DIFF'}
                          variant={row.consistent ? 'COMPLETED' : 'ERROR'}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {latest.skipped && latest.skipped.length > 0 && (
              <div className="p-3 border-t border-cg-border bg-cg-bg/70 font-mono text-[11px] text-cg-amber">
                Skipped: {latest.skipped.map((s) => `${s.mode} (${s.reason})`).join('; ')}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
