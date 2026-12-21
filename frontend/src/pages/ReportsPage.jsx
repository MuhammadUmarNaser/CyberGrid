import React, { useCallback, useEffect, useState } from 'react';
import { FileSpreadsheet, Download, RefreshCw, AlertTriangle, CheckCircle2 } from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';
import {
  fetchReports,
  fetchReportDetail,
  getReportCsvExportUrl,
  extractApiError,
} from '../services/api.js';

export default function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      const list = await fetchReports();
      setReports(list);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].analysis_id);
      }
      setErrorMsg('');
    } catch (err) {
      setErrorMsg(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    let cancelled = false;
    if (!selectedId) {
      setDetail(null);
      return undefined;
    }
    const loadDetail = async () => {
      try {
        const rep = await fetchReportDetail(selectedId);
        if (!cancelled) setDetail(rep);
      } catch (err) {
        if (!cancelled) setErrorMsg(extractApiError(err));
      }
    };
    loadDetail();
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div className="border border-cg-red/70 bg-cg-red/10 px-4 py-3 flex items-center gap-2 font-mono text-xs text-cg-red">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Report Index */}
        <div className="xl:col-span-4 cg-panel flex flex-col">
          <div className="px-4 py-3 border-b border-cg-border flex items-center justify-between">
            <span className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
              Generated Reports ({reports.length})
            </span>
            <button
              type="button"
              onClick={loadList}
              className="p-1.5 border border-cg-border text-cg-muted hover:text-cg-lime"
              title="Refresh reports"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
          <div className="divide-y divide-cg-border max-h-[600px] overflow-y-auto flex-1">
            {reports.length === 0 ? (
              <div className="p-8 text-center font-mono text-xs text-cg-dim">
                NO REPORTS AVAILABLE — EXECUTE AN ANALYSIS RUN FIRST
              </div>
            ) : (
              reports.map((r) => {
                const isSel = r.analysis_id === selectedId;
                return (
                  <button
                    key={r.analysis_id}
                    type="button"
                    onClick={() => setSelectedId(r.analysis_id)}
                    className={`w-full text-left p-3.5 font-mono text-[11px] space-y-1 transition-colors ${
                      isSel
                        ? 'bg-cg-lime/10 border-l-2 border-l-cg-lime'
                        : 'hover:bg-cg-elevated'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-cg-lime font-semibold">{r.report_id}</span>
                      <StatusBadge label={r.mode.toUpperCase()} variant="ACTIVE" showSquare={false} />
                    </div>
                    <div className="text-cg-text truncate">{r.filename}</div>
                    <div className="flex justify-between text-[10px] text-cg-muted">
                      <span>{r.total_records.toLocaleString()} rows</span>
                      <span className="text-cg-red">{r.total_threats} threats</span>
                      <span>{r.execution_time_ms.toFixed(1)} ms</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Full Report Preview */}
        <div className="xl:col-span-8 cg-panel p-5 space-y-5">
          {!detail ? (
            <div className="h-[360px] flex flex-col items-center justify-center text-center font-mono text-xs text-cg-dim gap-2">
              <FileSpreadsheet className="w-8 h-8 text-cg-borderBright" />
              <span>SELECT A REPORT FROM THE LEFT TO INSPECT & EXPORT CSV</span>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-cg-border">
                <div>
                  <div className="font-mono text-[10px] text-cg-lime uppercase tracking-[0.14em]">
                    {detail.report_id}
                  </div>
                  <h2 className="font-mono text-base font-semibold text-cg-text mt-0.5">
                    {detail.dataset.filename}
                  </h2>
                  <div className="font-mono text-[10px] text-cg-dim mt-1 space-y-0.5">
                    <div>
                      Dataset Events:{' '}
                      <span className="text-cg-muted">
                        {detail.dataset.event_timestamp_min?.replace('T', ' ').slice(0, 19) || '--'}{' '}
                        →{' '}
                        {detail.dataset.event_timestamp_max?.replace('T', ' ').slice(0, 19) || '--'}{' '}
                        UTC
                      </span>
                    </div>
                    <div>
                      Report Generated:{' '}
                      {(detail.report_generated_at || detail.generated_at)
                        .replace('T', ' ')
                        .slice(0, 19)}{' '}
                      UTC
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <a
                    href={getReportCsvExportUrl(detail.analysis_id, 'zip')}
                    download={`cybergrid_report_${detail.analysis_id}.zip`}
                    className="px-3.5 py-2 bg-cg-lime text-cg-bg font-mono text-[11px] font-bold uppercase tracking-[0.1em] hover:bg-cg-limeDim inline-flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>EXPORT ZIP</span>
                  </a>
                  <a
                    href={getReportCsvExportUrl(detail.analysis_id, 'metrics')}
                    download={`cybergrid_metrics_${detail.analysis_id}.csv`}
                    className="px-2.5 py-2 border border-cg-border bg-cg-bg text-cg-text font-mono text-[10px] uppercase hover:border-cg-lime hover:text-cg-lime"
                  >
                    Metrics CSV
                  </a>
                  <a
                    href={getReportCsvExportUrl(detail.analysis_id, 'workers')}
                    download={`cybergrid_workers_${detail.analysis_id}.csv`}
                    className="px-2.5 py-2 border border-cg-border bg-cg-bg text-cg-text font-mono text-[10px] uppercase hover:border-cg-lime hover:text-cg-lime"
                  >
                    Workers CSV
                  </a>
                  <a
                    href={getReportCsvExportUrl(detail.analysis_id, 'threats')}
                    download={`cybergrid_threats_${detail.analysis_id}.csv`}
                    className="px-2.5 py-2 border border-cg-border bg-cg-bg text-cg-text font-mono text-[10px] uppercase hover:border-cg-lime hover:text-cg-lime"
                  >
                    Threats CSV
                  </a>
                </div>
              </div>

              {/* Execution Summary Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono text-xs">
                <div className="bg-cg-bg border border-cg-border p-3">
                  <div className="text-[10px] text-cg-dim uppercase">Records</div>
                  <div className="text-base text-cg-text font-semibold mt-0.5">
                    {detail.threat_summary.total_records.toLocaleString()}
                  </div>
                </div>
                <div className="bg-cg-bg border border-cg-border p-3">
                  <div className="text-[10px] text-cg-dim uppercase">Threats</div>
                  <div className="text-base text-cg-red font-semibold mt-0.5">
                    {detail.threat_summary.total_threats}
                  </div>
                </div>
                <div className="bg-cg-bg border border-cg-border p-3">
                  <div className="text-[10px] text-cg-dim uppercase">Exec Time</div>
                  <div className="text-base text-cg-amber font-semibold mt-0.5">
                    {detail.execution.execution_time_ms.toFixed(2)} ms
                  </div>
                </div>
                <div className="bg-cg-bg border border-cg-border p-3">
                  <div className="text-[10px] text-cg-dim uppercase">Throughput</div>
                  <div className="text-base text-cg-lime font-semibold mt-0.5">
                    {detail.execution.throughput_rps.toLocaleString()} r/s
                  </div>
                </div>
              </div>

              {/* PDC Metrics & Consistency */}
              <div className="bg-cg-bg border border-cg-border p-4 font-mono text-[11px] grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <span className="text-cg-dim">MODE / UNITS:</span>{' '}
                  <span className="text-cg-text uppercase">
                    {detail.execution.mode} ({detail.execution.workers_used}{' '}
                    {detail.execution.worker_unit})
                  </span>
                </div>
                <div>
                  <span className="text-cg-dim">SPEEDUP:</span>{' '}
                  <span className="text-cg-lime">
                    {detail.execution.speedup != null
                      ? `${detail.execution.speedup.toFixed(3)}x`
                      : 'N/A'}
                  </span>
                </div>
                <div>
                  <span className="text-cg-dim">EFFICIENCY:</span>{' '}
                  <span className="text-cg-emerald">
                    {detail.execution.efficiency_pct != null
                      ? `${detail.execution.efficiency_pct.toFixed(1)}%`
                      : 'N/A'}
                  </span>
                </div>
              </div>

              {/* Worker Breakdown */}
              {detail.workers && detail.workers.length > 0 && (
                <div>
                  <div className="font-mono text-xs uppercase tracking-[0.12em] text-cg-text mb-2">
                    Worker Performance Breakdown
                  </div>
                  <div className="overflow-x-auto border border-cg-border">
                    <table className="w-full text-left border-collapse font-mono text-[11px]">
                      <thead>
                        <tr className="bg-cg-bg border-b border-cg-border text-[10px] uppercase text-cg-muted">
                          <th className="py-2 px-3">Worker</th>
                          <th className="py-2 px-3">Status</th>
                          <th className="py-2 px-3">PID</th>
                          <th className="py-2 px-3 text-right">Records</th>
                          <th className="py-2 px-3 text-right">Threats</th>
                          <th className="py-2 px-3 text-right">Duration (ms)</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.workers.map((w) => (
                          <tr key={w.worker_id} className="border-b border-cg-border">
                            <td className="py-2 px-3 text-cg-text">{w.worker_id}</td>
                            <td className="py-2 px-3">
                              <StatusBadge label={w.status} variant={w.status} />
                            </td>
                            <td className="py-2 px-3 text-cg-muted">{w.pid ?? '--'}</td>
                            <td className="py-2 px-3 text-right text-cg-lime">
                              {(w.records_processed || 0).toLocaleString()}
                            </td>
                            <td className="py-2 px-3 text-right text-cg-red">
                              {w.threats_detected || 0}
                            </td>
                            <td className="py-2 px-3 text-right text-cg-amber">
                              {(w.processing_ms || 0).toFixed(2)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="flex items-center gap-2 font-mono text-[11px] text-cg-emerald">
                <CheckCircle2 className="w-4 h-4" />
                <span>
                  CSV export includes execution summary, worker performance, and all{' '}
                  {detail.threats.length} rule-based detection records.
                </span>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
