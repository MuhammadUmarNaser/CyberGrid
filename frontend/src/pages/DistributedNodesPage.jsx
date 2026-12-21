import React, { useCallback, useEffect, useState } from 'react';
import { Server, Cpu, RefreshCw, Shield, AlertTriangle, ArrowDown } from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';
import ProgressBar from '../components/ProgressBar.jsx';
import { fetchWorkersStatus, extractApiError } from '../services/api.js';

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function DistributedNodesPage() {
  const [snapshot, setSnapshot] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const loadStatus = useCallback(async (quiet = false) => {
    if (!quiet) setRefreshing(true);
    try {
      const data = await fetchWorkersStatus();
      setSnapshot(data);
      setErrorMsg('');
    } catch (err) {
      setErrorMsg(extractApiError(err));
    } finally {
      if (!quiet) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadStatus(false);
    const interval = setInterval(() => loadStatus(true), 1500);
    return () => clearInterval(interval);
  }, [loadStatus]);

  const master = snapshot?.master;
  const workers = snapshot?.workers || [];
  const summary = snapshot?.summary || { total_workers: 0, idle: 0, processing: 0, completed: 0, error: 0 };
  const maxRecords = Math.max(...workers.map((w) => w.records_processed || 0), 1);

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div className="border border-cg-red/70 bg-cg-red/10 px-4 py-3 flex items-center gap-2 font-mono text-xs text-cg-red">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Top Controls & Worker State Counters */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 font-mono">
        <div className="cg-panel p-3">
          <div className="text-[10px] text-cg-dim uppercase">Total Workers</div>
          <div className="text-xl text-cg-text font-semibold mt-1">{summary.total_workers}</div>
        </div>
        <div className="cg-panel p-3">
          <div className="text-[10px] text-cg-dim uppercase">Idle</div>
          <div className="text-xl text-cg-muted font-semibold mt-1">{summary.idle}</div>
        </div>
        <div className="cg-panel p-3">
          <div className="text-[10px] text-cg-dim uppercase">Processing</div>
          <div className="text-xl text-cg-amber font-semibold mt-1">{summary.processing}</div>
        </div>
        <div className="cg-panel p-3">
          <div className="text-[10px] text-cg-dim uppercase">Completed</div>
          <div className="text-xl text-cg-lime font-semibold mt-1">{summary.completed}</div>
        </div>
        <div className="cg-panel p-3 flex items-center justify-between gap-2">
          <div>
            <div className="text-[10px] text-cg-dim uppercase">Error</div>
            <div className="text-xl text-cg-red font-semibold mt-1">{summary.error}</div>
          </div>
          <button
            type="button"
            onClick={() => loadStatus(false)}
            className="p-2 border border-cg-border bg-cg-elevated text-cg-muted hover:text-cg-lime hover:border-cg-lime transition-colors"
            title="Refresh worker snapshot"
          >
            <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Master Coordinator Command Block (Rectangular Architecture) */}
      <div className="cg-panel border-cg-lime/60 cg-lime-glow p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-11 h-11 border border-cg-lime bg-cg-bg flex items-center justify-center text-cg-lime shrink-0">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-cg-lime">
                Master Coordinator // {master?.node_id || 'MASTER-00'}
              </div>
              <div className="font-mono text-base font-semibold text-cg-text mt-0.5">
                CENTRAL TASK DISPATCH & RESULT AGGREGATOR
              </div>
              <div className="font-mono text-[11px] text-cg-muted mt-1">
                MODE: <span className="text-cg-text uppercase">{master?.active_mode || 'IDLE'}</span>{' '}
                // DATASET:{' '}
                <span className="text-cg-text">{master?.active_dataset || 'NONE'}</span>{' '}
                // LAST RUN:{' '}
                <span className="text-cg-lime">{master?.last_run_id || '--'}</span>
              </div>
            </div>
          </div>
          <StatusBadge label={master?.status || 'IDLE'} variant={master?.status || 'IDLE'} />
        </div>

        {/* Synchronization Primitives Strip */}
        <div className="mt-4 pt-4 border-t border-cg-border grid grid-cols-1 md:grid-cols-3 gap-3 font-mono text-[11px]">
          <div className="bg-cg-bg border border-cg-border p-2.5 flex items-center justify-between">
            <span className="text-cg-dim uppercase">State Lock</span>
            <span className="text-cg-emerald">{master?.synchronization?.lock || 'threading.RLock'}</span>
          </div>
          <div className="bg-cg-bg border border-cg-border p-2.5 flex items-center justify-between">
            <span className="text-cg-dim uppercase">Task Queue</span>
            <span className="text-cg-emerald">{master?.synchronization?.task_queue || 'queue.Queue'}</span>
          </div>
          <div className="bg-cg-bg border border-cg-border p-2.5 flex items-center justify-between">
            <span className="text-cg-dim uppercase">Job Signal</span>
            <span className="text-cg-emerald">{master?.synchronization?.signal || 'threading.Event'}</span>
          </div>
        </div>

        <div className="mt-4">
          <ProgressBar
            label="Chunk Completion Progress"
            value={
              master?.total_chunks
                ? ((master.completed_chunks + master.failed_chunks) / master.total_chunks) * 100
                : 0
            }
            rightText={`${master?.completed_chunks ?? 0} / ${master?.total_chunks ?? 0} completed`}
            tone={master?.failed_chunks > 0 ? 'amber' : 'lime'}
            height="h-2.5"
          />
        </div>
      </div>

      {/* Structural Dispatch Indicator (Rectangular — No Circular Graph) */}
      <div className="flex items-center justify-center gap-3 font-mono text-[10px] uppercase tracking-[0.14em] text-cg-dim">
        <span className="h-[1px] flex-1 bg-cg-border" />
        <ArrowDown className="w-3.5 h-3.5 text-cg-lime" />
        <span>IP-GROUPED CHUNK DISTRIBUTION TO WORKER NODES</span>
        <ArrowDown className="w-3.5 h-3.5 text-cg-lime" />
        <span className="h-[1px] flex-1 bg-cg-border" />
      </div>

      {/* Rectangular / Square Worker Node Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {workers.map((worker) => {
          const status = worker.status || 'IDLE';
          const borderClass =
            status === 'COMPLETED'
              ? 'border-cg-lime/60'
              : status === 'PROCESSING'
              ? 'border-cg-amber/70'
              : status === 'ERROR'
              ? 'border-cg-red/70'
              : 'border-cg-border';

          const barTone =
            status === 'COMPLETED'
              ? 'lime'
              : status === 'PROCESSING'
              ? 'amber'
              : status === 'ERROR'
              ? 'red'
              : 'emerald';

          const sharePct =
            worker.records_processed > 0
              ? (worker.records_processed / maxRecords) * 100
              : 0;

          return (
            <div
              key={worker.worker_id}
              className={`bg-cg-panel border ${borderClass} p-4 flex flex-col justify-between min-h-[250px] transition-colors`}
            >
              <div>
                {/* Worker Card Header */}
                <div className="flex items-start justify-between gap-2 pb-3 border-b border-cg-border">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="w-8 h-8 border border-cg-borderBright bg-cg-elevated flex items-center justify-center text-cg-lime shrink-0">
                      <Cpu className="w-4 h-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-bold text-cg-text truncate">
                        {worker.label || worker.worker_id}
                      </div>
                      <div className="font-mono text-[10px] text-cg-dim uppercase">
                        {worker.worker_id} // {worker.mode || 'idle'}
                      </div>
                    </div>
                  </div>
                  <StatusBadge label={status} variant={status} />
                </div>

                {/* Worker Telemetry Specs */}
                <div className="mt-3 space-y-2 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-cg-dim">PID</span>
                    <span className="text-cg-text">{worker.pid ?? '--'}</span>
                  </div>
                  {worker.endpoint && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-cg-dim">ENDPOINT</span>
                      <span className="text-cg-emerald truncate">{worker.endpoint}</span>
                    </div>
                  )}
                  <div className="flex items-center justify-between">
                    <span className="text-cg-dim">TASKS</span>
                    <span className="text-cg-text">
                      {worker.tasks_completed ?? 0} / {worker.tasks_assigned ?? 0}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-cg-dim">RECORDS</span>
                    <span className="text-cg-lime font-semibold">
                      {(worker.records_processed ?? 0).toLocaleString()}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-cg-dim">THREATS</span>
                    <span className="text-cg-red font-semibold">
                      {worker.threats_detected ?? 0}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-cg-dim">DURATION</span>
                    <span className="text-cg-amber">
                      {(worker.processing_ms ?? 0).toFixed(2)} ms
                    </span>
                  </div>
                  {(worker.bytes_sent > 0 || worker.bytes_received > 0) && (
                    <div className="flex items-center justify-between text-[10px] pt-1 border-t border-cg-border">
                      <span className="text-cg-dim">TCP I/O</span>
                      <span className="text-cg-muted">
                        ↑{formatBytes(worker.bytes_sent)} / ↓{formatBytes(worker.bytes_received)}
                      </span>
                    </div>
                  )}
                </div>
              </div>

              <div className="mt-4 pt-3 border-t border-cg-border space-y-2">
                <ProgressBar
                  label="Chunk Load Share"
                  value={sharePct}
                  rightText={`${sharePct.toFixed(0)}%`}
                  tone={barTone}
                  height="h-2"
                />
                {worker.error && (
                  <div className="p-2 bg-cg-red/10 border border-cg-red/60 font-mono text-[10px] text-cg-red break-words">
                    ERR: {worker.error}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Lifecycle Legend */}
      <div className="cg-panel p-4 flex flex-wrap items-center justify-between gap-3 font-mono text-[11px]">
        <div className="flex items-center gap-2 text-cg-muted">
          <Shield className="w-4 h-4 text-cg-emerald" />
          <span>
            Lifecycle: <span className="text-cg-text">IDLE → PROCESSING → COMPLETED</span> | Failure:{' '}
            <span className="text-cg-red">IDLE → PROCESSING → ERROR</span>
          </span>
        </div>
        <div className="text-[10px] text-cg-dim">
          AUTO-POLLING /api/workers/status EVERY 1.5s
        </div>
      </div>
    </div>
  );
}
