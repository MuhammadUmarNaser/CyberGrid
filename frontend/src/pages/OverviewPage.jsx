import React from 'react';
import {
  Database,
  ShieldAlert,
  Cpu,
  Terminal,
  ArrowRight,
  Clock,
  Zap,
  Layers,
} from 'lucide-react';
import StatCard from '../components/StatCard.jsx';
import StatusBadge from '../components/StatusBadge.jsx';
import ProgressBar from '../components/ProgressBar.jsx';
import ActivityChart from '../components/ActivityChart.jsx';

export default function OverviewPage({
  overview,
  systemInfo,
  onNavigateAnalysis,
  onOpenAnalysis,
  onQuickAnalyze,
  busy,
}) {
  const latest = overview?.latest_analysis || null;
  const totalLogs = overview?.total_logs_analyzed ?? 0;
  const totalThreats = overview?.total_threats_detected ?? 0;
  const activeWorkers = overview?.active_workers ?? 0;
  const status = overview?.processing_status || 'IDLE';
  const recentRuns = overview?.recent_runs || [];
  const engines = systemInfo?.engines || [];

  const severityBreakdown = latest?.summary?.severity_breakdown || {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  const latestThreatsCount = Math.max(latest?.summary?.total_threats || 0, 1);

  return (
    <div className="space-y-5">
      {/* KPI Strip — Full Phase 3 Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        <StatCard
          label="Total Logs Analyzed"
          value={totalLogs.toLocaleString()}
          subtext={`${overview?.total_datasets ?? 0} dataset(s) registered`}
          icon={Database}
          tone="lime"
        />
        <StatCard
          label="Total Threats"
          value={totalThreats.toLocaleString()}
          subtext="Rule-based detections"
          icon={ShieldAlert}
          tone={totalThreats > 0 ? 'amber' : 'neutral'}
        />
        <StatCard
          label="Critical Threats"
          value={(overview?.critical_threats ?? severityBreakdown.CRITICAL ?? 0).toLocaleString()}
          subtext="Latest run critical count"
          icon={ShieldAlert}
          tone={(overview?.critical_threats ?? 0) > 0 ? 'red' : 'neutral'}
        />
        <StatCard
          label="Active Workers"
          value={`${activeWorkers} / ${systemInfo?.cpu_count ?? 1}`}
          subtext={`Mode: ${String(overview?.current_mode || 'idle').toUpperCase()}`}
          icon={Cpu}
          tone="emerald"
        />
        <StatCard
          label="Completed Jobs"
          value={(overview?.completed_jobs ?? overview?.total_runs ?? 0).toLocaleString()}
          subtext={`Last: ${latest ? latest.analysis_id : 'none'}`}
          icon={Terminal}
          tone="lime"
        />
        <StatCard
          label="Failed Jobs"
          value={(overview?.failed_jobs ?? 0).toLocaleString()}
          subtext={`Status: ${status}`}
          icon={Terminal}
          tone={(overview?.failed_jobs ?? 0) > 0 ? 'red' : 'neutral'}
        />
      </div>

      {/* Onboarding Banner if no analysis run yet */}
      {!latest && (
        <div className="cg-panel border-cg-lime/40 cg-lime-glow p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-cg-lime">
              Initial Baseline Ready
            </div>
            <h2 className="mt-1 text-lg font-semibold text-cg-text">
              No analysis runs executed in this session yet
            </h2>
            <p className="mt-1 text-sm text-cg-muted max-w-2xl">
              Launch a sequential baseline scan on the bundled synthetic CSV authentication log
              dataset, or open the Log Analysis Console to upload your own CSV / TXT file.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={busy}
              onClick={onQuickAnalyze}
              className="px-4 py-2.5 bg-cg-lime text-cg-bg font-mono text-xs font-bold uppercase tracking-[0.12em] hover:bg-cg-limeDim transition-colors disabled:opacity-50"
            >
              {busy ? 'ANALYZING...' : 'RUN SAMPLE BASELINE'}
            </button>
            <button
              type="button"
              onClick={onNavigateAnalysis}
              className="px-4 py-2.5 border border-cg-borderBright bg-cg-elevated text-cg-text font-mono text-xs uppercase tracking-[0.12em] hover:border-cg-lime hover:text-cg-lime transition-colors inline-flex items-center gap-2"
            >
              <span>OPEN CONSOLE</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Main Analytics Grid: Activity Chart + Severity Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 cg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-3 border-b border-cg-border">
            <div>
              <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
                System Activity Telemetry
              </div>
              <div className="font-mono text-[10px] text-cg-dim mt-0.5">
                {latest
                  ? `${latest.filename} // ${latest.summary.total_records.toLocaleString()} records`
                  : 'Real log volume, failed auth attempts, and flagged threats'}
              </div>
            </div>
            <div className="flex items-center gap-3 font-mono text-[10px] text-cg-muted">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 bg-cg-emerald" /> TOTAL
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 bg-cg-red" /> FAILED
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 bg-cg-lime" /> THREATS
              </span>
            </div>
          </div>
          <ActivityChart timeline={latest?.timeline || []} />
        </div>

        {/* Severity Breakdown — Horizontal Bars Only */}
        <div className="cg-panel p-4 flex flex-col">
          <div className="pb-3 mb-4 border-b border-cg-border">
            <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
              Threat Severity Distribution
            </div>
            <div className="font-mono text-[10px] text-cg-dim mt-0.5">
              {latest
                ? `${latest.summary.total_threats} rule-based detections in ${latest.analysis_id}`
                : 'No completed run yet'}
            </div>
          </div>

          <div className="space-y-4 flex-1">
            {[
              { key: 'CRITICAL', tone: 'red', label: 'Critical Severity' },
              { key: 'HIGH', tone: 'amber', label: 'High Severity' },
              { key: 'MEDIUM', tone: 'amber', label: 'Medium Severity' },
              { key: 'LOW', tone: 'emerald', label: 'Low Severity' },
            ].map((row) => {
              const count = severityBreakdown[row.key] || 0;
              const pct = latest ? (count / latestThreatsCount) * 100 : 0;
              return (
                <ProgressBar
                  key={row.key}
                  label={row.label}
                  value={pct}
                  rightText={`${count} (${pct.toFixed(0)}%)`}
                  tone={row.tone}
                  height="h-2.5"
                />
              );
            })}
          </div>

          <div className="mt-5 pt-3 border-t border-cg-border grid grid-cols-2 gap-2 font-mono text-[11px]">
            <div className="bg-cg-bg border border-cg-border p-2.5">
              <div className="text-[10px] text-cg-dim uppercase">Suspicious IPs</div>
              <div className="text-cg-lime text-base font-semibold mt-0.5">
                {latest?.summary?.suspicious_ip_count ?? 0}
              </div>
            </div>
            <div className="bg-cg-bg border border-cg-border p-2.5">
              <div className="text-[10px] text-cg-dim uppercase">Failed Logins</div>
              <div className="text-cg-red text-base font-semibold mt-0.5">
                {latest?.summary?.failed_attempts?.toLocaleString() ?? 0}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Processing Engine Grid (Rectangular Nodes — Strict Design Rule) */}
      <div className="cg-panel p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-4 border-b border-cg-border">
          <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
            <Layers className="w-3.5 h-3.5 text-cg-lime" />
            <span>Processing Engine Architecture</span>
          </div>
          <span className="font-mono text-[10px] text-cg-dim">
            ACTUAL MEASURED PERFORMANCE — ZERO SIMULATED METRICS
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {engines.map((engine) => {
            const isSeq = engine.id === 'sequential';
            const isActive = engine.status === 'ACTIVE';
            return (
              <div
                key={engine.id}
                className={`border p-4 flex flex-col justify-between min-h-[150px] ${
                  isActive
                    ? 'border-cg-lime/60 bg-cg-elevated'
                    : 'border-cg-border bg-cg-bg/60 opacity-75'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <span className="font-mono text-[10px] text-cg-dim uppercase">
                      PHASE {engine.phase}
                    </span>
                    <StatusBadge label={engine.status} variant={engine.status} />
                  </div>
                  <div className="font-mono text-sm font-semibold text-cg-text">{engine.name}</div>
                  <p className="mt-1.5 text-xs text-cg-muted leading-relaxed">
                    {engine.description}
                  </p>
                </div>

                {isSeq && latest ? (
                  <div className="mt-4 pt-3 border-t border-cg-border grid grid-cols-2 gap-2 font-mono text-[11px]">
                    <div>
                      <div className="text-[9px] text-cg-dim flex items-center gap-1">
                        <Clock className="w-2.5 h-2.5" /> TIME (T_seq)
                      </div>
                      <div className="text-cg-lime font-semibold">
                        {latest.performance.execution_time_ms.toFixed(1)} ms
                      </div>
                    </div>
                    <div>
                      <div className="text-[9px] text-cg-dim flex items-center gap-1">
                        <Zap className="w-2.5 h-2.5" /> THROUGHPUT
                      </div>
                      <div className="text-cg-text font-semibold">
                        {latest.performance.throughput_rps.toLocaleString()} r/s
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="mt-4 pt-3 border-t border-cg-border font-mono text-[10px] text-cg-dim">
                    {isSeq ? 'Awaiting baseline run' : 'Unlocks in Phase 2 benchmarking'}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Bottom Row: Recent Security Events + Run History */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 cg-panel">
          <div className="px-4 py-3 border-b border-cg-border flex items-center justify-between">
            <div className="font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
              Recent Security Events
            </div>
            <button
              type="button"
              onClick={onNavigateAnalysis}
              className="font-mono text-[11px] text-cg-lime hover:underline inline-flex items-center gap-1"
            >
              <span>Inspect All</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-cg-border bg-cg-bg/60 text-[10px] uppercase tracking-[0.12em] text-cg-muted">
                  <th className="py-2 px-4">Severity</th>
                  <th className="py-2 px-3">Event Type</th>
                  <th className="py-2 px-3">Source IP</th>
                  <th className="py-2 px-3 text-right">Events</th>
                  <th className="py-2 px-4">Evidence Summary</th>
                </tr>
              </thead>
              <tbody>
                {!latest || latest.threats.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-cg-dim">
                      NO SECURITY EVENTS RECORDED YET
                    </td>
                  </tr>
                ) : (
                  latest.threats.slice(0, 6).map((threat) => (
                    <tr
                      key={threat.id}
                      className="border-b border-cg-border hover:bg-cg-elevated/60"
                    >
                      <td className="py-2.5 px-4">
                        <StatusBadge label={threat.severity} variant={threat.severity} />
                      </td>
                      <td className="py-2.5 px-3 text-cg-text whitespace-nowrap">
                        {threat.event_type}
                      </td>
                      <td className="py-2.5 px-3 text-cg-lime whitespace-nowrap">
                        {threat.source_ip}
                      </td>
                      <td className="py-2.5 px-3 text-right text-cg-text font-semibold">
                        {threat.event_count}
                      </td>
                      <td className="py-2.5 px-4 text-cg-muted max-w-xs truncate">
                        {threat.reason}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Analysis Runs */}
        <div className="cg-panel flex flex-col">
          <div className="px-4 py-3 border-b border-cg-border font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
            Recent Analysis Runs
          </div>
          <div className="divide-y divide-cg-border flex-1">
            {recentRuns.length === 0 ? (
              <div className="p-6 text-center font-mono text-xs text-cg-dim">
                NO COMPLETED RUNS
              </div>
            ) : (
              recentRuns.slice(0, 5).map((run) => (
                <button
                  key={run.analysis_id}
                  type="button"
                  onClick={() => onOpenAnalysis && onOpenAnalysis(run.analysis_id)}
                  className="w-full text-left p-3.5 font-mono text-[11px] space-y-1 hover:bg-cg-elevated transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-cg-lime font-semibold">{run.analysis_id}</span>
                    <span className="text-cg-dim uppercase">{run.mode}</span>
                  </div>
                  <div className="text-cg-text truncate">{run.filename}</div>
                  <div className="flex items-center justify-between text-[10px] text-cg-muted pt-0.5">
                    <span>{run.total_records.toLocaleString()} logs</span>
                    <span className="text-cg-red">{run.total_threats} threats</span>
                    <span>{run.execution_time_ms.toFixed(1)} ms</span>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
