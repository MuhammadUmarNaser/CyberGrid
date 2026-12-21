import React, { useEffect, useState } from 'react';
import { ShieldAlert, Search, X, ArrowUpDown, AlertTriangle } from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';
import ProgressBar from '../components/ProgressBar.jsx';
import { fetchThreatsIntel, extractApiError } from '../services/api.js';

const CATEGORY_LABELS = {
  BRUTE_FORCE_IP: 'Repeated Failed Login Attempts',
  RAPID_AUTH_FAILURE_WINDOW: 'Suspicious Auth Failures in Window',
  SUSPICIOUS_LOGIN_FREQUENCY: 'Unusual Login Frequency',
  SUCCESS_AFTER_FAILURES: 'Success Following Repeated Failures',
};

export default function ThreatIntelligencePage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [selectedThreat, setSelectedThreat] = useState(null);

  const [analysisId, setAnalysisId] = useState('');
  const [severity, setSeverity] = useState('ALL');
  const [eventType, setEventType] = useState('ALL');
  const [ip, setIp] = useState('');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('severity');
  const [sortDir, setSortDir] = useState('asc');
  const [page, setPage] = useState(1);

  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(async () => {
      setLoading(true);
      try {
        const res = await fetchThreatsIntel(
          {
            analysis_id: analysisId || undefined,
            severity,
            event_type: eventType,
            ip,
            search,
            sort_by: sortBy,
            sort_dir: sortDir,
            page,
            page_size: 15,
          },
          controller.signal
        );
        if (!controller.signal.aborted) {
          setData(res);
          setErrorMsg('');
        }
      } catch (err) {
        if (controller.signal.aborted || err?.code === 'ERR_CANCELED') return;
        if (err?.response?.status === 404 && analysisId) {
          setAnalysisId('');
        }
        setErrorMsg(extractApiError(err));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 120);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [analysisId, severity, eventType, ip, search, sortBy, sortDir, page]);

  const toggleSort = (field) => {
    if (sortBy === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(field);
      setSortDir(field === 'event_count' ? 'desc' : 'asc');
    }
    setPage(1);
  };

  const sev = data?.severity_summary || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const cats = data?.category_summary || {};
  const maxCat = Math.max(...Object.values(cats), 1);
  const runs = data?.available_runs || [];
  const threats = data?.threats || [];

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div className="border border-cg-red/70 bg-cg-red/10 px-4 py-3 flex items-center gap-2 font-mono text-xs text-cg-red">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Disclaimer Banner */}
      <div className="cg-panel px-4 py-2.5 font-mono text-[11px] text-cg-muted flex flex-wrap items-center justify-between gap-2">
        <span>
          Detections represent <span className="text-cg-emerald">rule-based suspicious activity</span>{' '}
          indicators — not confirmed malicious attribution or ML predictions.
        </span>
        {runs.length > 0 && (
          <select
            value={analysisId || data?.analysis_id || ''}
            onChange={(e) => {
              setAnalysisId(e.target.value);
              setPage(1);
              setSelectedThreat(null);
            }}
            className="bg-cg-bg border border-cg-border px-2 py-1 text-[11px] text-cg-text focus:outline-none focus:border-cg-lime"
          >
            {runs.map((r) => (
              <option key={r.analysis_id} value={r.analysis_id}>
                {r.analysis_id} — {r.filename} ({r.mode})
              </option>
            ))}
          </select>
        )}
      </div>

      {/* Threat Summary KPIs */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 font-mono">
        <div className="cg-panel p-3.5">
          <div className="text-[10px] text-cg-dim uppercase">Total Detections</div>
          <div className="text-2xl font-semibold text-cg-text mt-1">{data?.total ?? 0}</div>
        </div>
        <div className="cg-panel p-3.5">
          <div className="text-[10px] text-cg-dim uppercase">Critical</div>
          <div className="text-2xl font-semibold text-cg-red mt-1">{sev.CRITICAL}</div>
        </div>
        <div className="cg-panel p-3.5">
          <div className="text-[10px] text-cg-dim uppercase">High</div>
          <div className="text-2xl font-semibold text-cg-amber mt-1">{sev.HIGH}</div>
        </div>
        <div className="cg-panel p-3.5">
          <div className="text-[10px] text-cg-dim uppercase">Medium</div>
          <div className="text-2xl font-semibold text-yellow-400 mt-1">{sev.MEDIUM}</div>
        </div>
        <div className="cg-panel p-3.5">
          <div className="text-[10px] text-cg-dim uppercase">Low</div>
          <div className="text-2xl font-semibold text-cg-emerald mt-1">{sev.LOW}</div>
        </div>
      </div>

      {/* Rule-Based Categories */}
      <div className="cg-panel p-4">
        <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text pb-2.5 mb-3 border-b border-cg-border flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-cg-lime" />
          <span>Implemented Rule-Based Categories</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {Object.entries(CATEGORY_LABELS).map(([key, label]) => {
            const count = cats[key] || 0;
            return (
              <button
                key={key}
                type="button"
                onClick={() => {
                  setEventType((prev) => (prev === key ? 'ALL' : key));
                  setPage(1);
                }}
                className={`text-left border p-3 transition-colors ${
                  eventType === key
                    ? 'border-cg-lime bg-cg-lime/10'
                    : 'border-cg-border bg-cg-bg/50 hover:border-cg-borderBright'
                }`}
              >
                <ProgressBar
                  label={label}
                  value={(count / maxCat) * 100}
                  rightText={`${count}`}
                  tone={count > 0 ? 'amber' : 'emerald'}
                  height="h-2"
                />
                <div className="font-mono text-[9px] text-cg-dim mt-1">{key}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Filter & Table + Detail Drawer Layout */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className={`${selectedThreat ? 'xl:col-span-8' : 'xl:col-span-12'} cg-panel`}>
          <div className="p-4 border-b border-cg-border grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 font-mono">
            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setPage(1);
              }}
              className="bg-cg-bg border border-cg-border px-2.5 py-1.5 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            >
              {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => (
                <option key={s} value={s}>
                  Severity: {s}
                </option>
              ))}
            </select>

            <select
              value={eventType}
              onChange={(e) => {
                setEventType(e.target.value);
                setPage(1);
              }}
              className="bg-cg-bg border border-cg-border px-2.5 py-1.5 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            >
              <option value="ALL">Category: ALL</option>
              {Object.keys(CATEGORY_LABELS).map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>

            <input
              type="text"
              value={ip}
              onChange={(e) => {
                setIp(e.target.value);
                setPage(1);
              }}
              placeholder="Filter IP (e.g. 203.0.113)"
              className="bg-cg-bg border border-cg-border px-2.5 py-1.5 text-xs text-cg-text placeholder:text-cg-dim focus:outline-none focus:border-cg-lime"
            />

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-cg-dim absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search user/reason..."
                className="w-full bg-cg-bg border border-cg-border pl-8 pr-2.5 py-1.5 text-xs text-cg-text placeholder:text-cg-dim focus:outline-none focus:border-cg-lime"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-cg-border bg-cg-bg/70 text-[10px] uppercase tracking-[0.1em] text-cg-muted">
                  <th className="py-2.5 px-3">
                    <button type="button" onClick={() => toggleSort('severity')} className="inline-flex items-center gap-1 hover:text-cg-lime">
                      Severity <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3">
                    <button type="button" onClick={() => toggleSort('event_type')} className="inline-flex items-center gap-1 hover:text-cg-lime">
                      Rule Type <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3">
                    <button type="button" onClick={() => toggleSort('source_ip')} className="inline-flex items-center gap-1 hover:text-cg-lime">
                      Source IP <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3 text-right">
                    <button type="button" onClick={() => toggleSort('event_count')} className="inline-flex items-center gap-1 hover:text-cg-lime">
                      Events <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3">
                    <button type="button" onClick={() => toggleSort('timestamp')} className="inline-flex items-center gap-1 hover:text-cg-lime">
                      Timestamp <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-cg-lime">
                      QUERYING THREAT INTELLIGENCE...
                    </td>
                  </tr>
                ) : !data?.analysis_id ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-cg-dim">
                      NO ANALYSIS PERFORMED YET — RUN A SCAN ON LOG ANALYSIS PAGE
                    </td>
                  </tr>
                ) : threats.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-cg-dim">
                      NO MATCHING SUSPICIOUS ACTIVITY DETECTIONS
                    </td>
                  </tr>
                ) : (
                  threats.map((t) => (
                    <tr
                      key={t.id}
                      onClick={() => setSelectedThreat(t)}
                      className={`border-b border-cg-border cursor-pointer transition-colors ${
                        selectedThreat?.id === t.id
                          ? 'bg-cg-lime/10'
                          : 'hover:bg-cg-elevated/70'
                      }`}
                    >
                      <td className="py-2.5 px-3">
                        <StatusBadge label={t.severity} variant={t.severity} />
                      </td>
                      <td className="py-2.5 px-3 text-cg-text whitespace-nowrap">{t.event_type}</td>
                      <td className="py-2.5 px-3 text-cg-lime whitespace-nowrap">{t.source_ip}</td>
                      <td className="py-2.5 px-3 text-right font-semibold text-cg-text">
                        {t.event_count}
                      </td>
                      <td className="py-2.5 px-3 text-cg-dim whitespace-nowrap">
                        {t.timestamp_start?.replace('T', ' ').slice(0, 19)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {data && data.total_pages > 1 && (
            <div className="px-4 py-2.5 border-t border-cg-border flex items-center justify-between font-mono text-[11px] text-cg-muted">
              <span>
                PAGE {data.page} / {data.total_pages} ({data.filtered_count} matches)
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="px-2.5 py-1 border border-cg-border hover:border-cg-lime disabled:opacity-40"
                >
                  PREV
                </button>
                <button
                  type="button"
                  disabled={page >= data.total_pages}
                  onClick={() => setPage((p) => p + 1)}
                  className="px-2.5 py-1 border border-cg-border hover:border-cg-lime disabled:opacity-40"
                >
                  NEXT
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Selected Threat Detail Panel */}
        {selectedThreat && (
          <div className="xl:col-span-4 cg-panel border-cg-lime/60 p-4 space-y-4">
            <div className="flex items-start justify-between gap-2 pb-3 border-b border-cg-border">
              <div>
                <div className="font-mono text-[10px] text-cg-dim">{selectedThreat.id}</div>
                <div className="font-mono text-sm font-semibold text-cg-lime mt-0.5">
                  {selectedThreat.source_ip}
                </div>
                <div className="mt-1.5">
                  <StatusBadge label={selectedThreat.severity} variant={selectedThreat.severity} />
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedThreat(null)}
                className="p-1 border border-cg-border text-cg-muted hover:text-cg-lime"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 font-mono text-[11px]">
              <div>
                <div className="text-[10px] text-cg-dim uppercase mb-1">Rule Explanation</div>
                <p className="text-cg-text font-sans text-xs leading-relaxed">
                  {selectedThreat.reason}
                </p>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="bg-cg-bg border border-cg-border p-2">
                  <div className="text-[9px] text-cg-dim">RELATED EVENTS</div>
                  <div className="text-sm text-cg-text font-semibold mt-0.5">
                    {selectedThreat.event_count}
                  </div>
                </div>
                <div className="bg-cg-bg border border-cg-border p-2">
                  <div className="text-[9px] text-cg-dim">CATEGORY</div>
                  <div className="text-[10px] text-cg-amber mt-0.5 break-all">
                    {selectedThreat.event_type}
                  </div>
                </div>
              </div>
              <div>
                <div className="text-[10px] text-cg-dim uppercase mb-1">Affected Accounts</div>
                <div className="flex flex-wrap gap-1">
                  {(selectedThreat.affected_users || []).map((u) => (
                    <span
                      key={u}
                      className="px-2 py-0.5 bg-cg-bg border border-cg-border text-cg-emerald text-[10px]"
                    >
                      {u}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <div className="text-[10px] text-cg-dim uppercase mb-1">Sample Evidence Records</div>
                <div className="border border-cg-border divide-y divide-cg-border max-h-60 overflow-y-auto">
                  {(selectedThreat.sample_events || []).map((ev, i) => (
                    <div key={i} className="p-2 bg-cg-bg text-[10px] space-y-0.5">
                      <div className="flex justify-between text-cg-dim">
                        <span>{ev.timestamp.replace('T', ' ').slice(0, 19)}</span>
                        <span className="text-cg-amber">{ev.status}</span>
                      </div>
                      <div className="text-cg-text">{ev.message}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
