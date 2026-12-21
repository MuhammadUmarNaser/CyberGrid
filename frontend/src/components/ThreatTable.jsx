import React, { useState } from 'react';
import { ChevronDown, ChevronRight, Search, Filter } from 'lucide-react';
import StatusBadge from './StatusBadge.jsx';

const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export default function ThreatTable({
  threats = [],
  totalCount = 0,
  filters,
  onFilterChange,
  eventTypes = [],
  loading = false,
  pageSize = 12,
}) {
  const [expandedId, setExpandedId] = useState(null);
  const [page, setPage] = useState(1);

  const totalPages = Math.max(1, Math.ceil(threats.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const visibleThreats = threats.slice((safePage - 1) * pageSize, safePage * pageSize);

  const toggleRow = (id) => {
    setExpandedId((prev) => (prev === id ? null : id));
  };

  return (
    <div className="cg-panel">
      {/* Header & Filter Bar */}
      <div className="p-4 border-b border-cg-border flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-[0.14em] text-cg-text">
            <Filter className="w-3.5 h-3.5 text-cg-lime" />
            <span>Detected Suspicious Records</span>
          </div>
          <div className="font-mono text-[11px] text-cg-muted">
            SHOWING <span className="text-cg-lime font-semibold">{threats.length}</span> OF{' '}
            <span className="text-cg-text font-semibold">{totalCount}</span> DETECTIONS
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {/* Severity filter */}
          <div>
            <label className="block font-mono text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1">
              Severity
            </label>
            <select
              value={filters.severity}
              onChange={(e) => onFilterChange({ ...filters, severity: e.target.value })}
              className="w-full bg-cg-bg border border-cg-border px-2.5 py-1.5 font-mono text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            >
              {SEVERITIES.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          </div>

          {/* Event type filter */}
          <div>
            <label className="block font-mono text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1">
              Event Type
            </label>
            <select
              value={filters.eventType}
              onChange={(e) => onFilterChange({ ...filters, eventType: e.target.value })}
              className="w-full bg-cg-bg border border-cg-border px-2.5 py-1.5 font-mono text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            >
              <option value="ALL">ALL</option>
              {eventTypes.map((ev) => (
                <option key={ev} value={ev}>
                  {ev}
                </option>
              ))}
            </select>
          </div>

          {/* IP filter */}
          <div>
            <label className="block font-mono text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1">
              Source IP
            </label>
            <input
              type="text"
              value={filters.ip}
              onChange={(e) => onFilterChange({ ...filters, ip: e.target.value })}
              placeholder="e.g. 203.0.113"
              className="w-full bg-cg-bg border border-cg-border px-2.5 py-1.5 font-mono text-xs text-cg-text placeholder:text-cg-dim focus:outline-none focus:border-cg-lime"
            />
          </div>

          {/* Keyword search */}
          <div>
            <label className="block font-mono text-[10px] uppercase tracking-[0.1em] text-cg-dim mb-1">
              Search Reason / User
            </label>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-cg-dim absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={filters.search}
                onChange={(e) => onFilterChange({ ...filters, search: e.target.value })}
                placeholder="admin, brute, window..."
                className="w-full bg-cg-bg border border-cg-border pl-8 pr-2.5 py-1.5 font-mono text-xs text-cg-text placeholder:text-cg-dim focus:outline-none focus:border-cg-lime"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Data Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-cg-border bg-cg-bg/70 font-mono text-[10px] uppercase tracking-[0.12em] text-cg-muted">
              <th className="py-2.5 px-3 w-8"></th>
              <th className="py-2.5 px-3">ID</th>
              <th className="py-2.5 px-3">Severity</th>
              <th className="py-2.5 px-3">Event Type</th>
              <th className="py-2.5 px-3">Source IP</th>
              <th className="py-2.5 px-3 text-right">Events</th>
              <th className="py-2.5 px-3">Detection Reason</th>
              <th className="py-2.5 px-3">Time Range (UTC)</th>
            </tr>
          </thead>
          <tbody className="font-mono text-xs">
            {loading ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-cg-lime">
                  FILTERING DETECTION RECORDS...
                </td>
              </tr>
            ) : threats.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-10 text-center text-cg-dim">
                  NO MATCHING THREAT DETECTIONS FOUND
                </td>
              </tr>
            ) : (
              visibleThreats.map((threat) => {
                const isExpanded = expandedId === threat.id;
                const startShort = threat.timestamp_start?.replace('T', ' ').slice(0, 19);
                const endShort = threat.timestamp_end?.replace('T', ' ').slice(11, 19);
                return (
                  <React.Fragment key={threat.id}>
                    <tr
                      onClick={() => toggleRow(threat.id)}
                      className={`border-b border-cg-border cursor-pointer transition-colors ${
                        isExpanded ? 'bg-cg-elevated' : 'hover:bg-cg-elevated/60'
                      }`}
                    >
                      <td className="py-2.5 px-3 text-cg-muted">
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5 text-cg-lime" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" />
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-cg-muted whitespace-nowrap">{threat.id}</td>
                      <td className="py-2.5 px-3">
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
                      <td className="py-2.5 px-3 text-cg-muted max-w-md truncate">
                        {threat.reason}
                      </td>
                      <td className="py-2.5 px-3 text-cg-dim whitespace-nowrap">
                        {startShort} - {endShort}
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="border-b border-cg-border bg-cg-bg/90">
                        <td colSpan={8} className="p-4">
                          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-3">
                            <div className="border border-cg-border bg-cg-panel p-3">
                              <div className="text-[10px] uppercase tracking-[0.12em] text-cg-dim mb-1">
                                Full Detection Reason
                              </div>
                              <p className="text-xs text-cg-text leading-relaxed font-sans">
                                {threat.reason}
                              </p>
                            </div>
                            <div className="border border-cg-border bg-cg-panel p-3">
                              <div className="text-[10px] uppercase tracking-[0.12em] text-cg-dim mb-1">
                                Targeted Accounts
                              </div>
                              <div className="flex flex-wrap gap-1.5 mt-1">
                                {(threat.affected_users || []).map((user) => (
                                  <span
                                    key={user}
                                    className="px-2 py-0.5 bg-cg-bg border border-cg-border text-cg-emerald text-[11px]"
                                  >
                                    {user}
                                  </span>
                                ))}
                              </div>
                            </div>
                            <div className="border border-cg-border bg-cg-panel p-3">
                              <div className="text-[10px] uppercase tracking-[0.12em] text-cg-dim mb-1">
                                Services Involved
                              </div>
                              <div className="flex flex-wrap gap-1.5 mt-1">
                                {(threat.services || []).map((svc) => (
                                  <span
                                    key={svc}
                                    className="px-2 py-0.5 bg-cg-bg border border-cg-border text-cg-text text-[11px]"
                                  >
                                    {svc}
                                  </span>
                                ))}
                              </div>
                            </div>
                          </div>

                          <div className="border border-cg-border bg-cg-panel">
                            <div className="px-3 py-1.5 border-b border-cg-border text-[10px] uppercase tracking-[0.12em] text-cg-lime">
                              Sample Evidence Log Records (Up to 5)
                            </div>
                            <div className="divide-y divide-cg-border">
                              {(threat.sample_events || []).map((ev, idx) => (
                                <div
                                  key={`${threat.id}-ev-${idx}`}
                                  className="px-3 py-2 text-[11px] grid grid-cols-1 md:grid-cols-12 gap-2"
                                >
                                  <span className="md:col-span-3 text-cg-dim">
                                    {ev.timestamp.replace('T', ' ').slice(0, 19)}
                                  </span>
                                  <span className="md:col-span-2 text-cg-amber">{ev.event_type}</span>
                                  <span className="md:col-span-2 text-cg-text">{ev.username}</span>
                                  <span className="md:col-span-5 text-cg-muted truncate">
                                    {ev.message}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      {threats.length > pageSize && (
        <div className="px-4 py-2.5 border-t border-cg-border flex items-center justify-between font-mono text-[11px] text-cg-muted">
          <span>
            PAGE {safePage} / {totalPages} ({threats.length} matching records)
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-2.5 py-1 border border-cg-border hover:border-cg-lime hover:text-cg-lime disabled:opacity-40"
            >
              PREV
            </button>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1 border border-cg-border hover:border-cg-lime hover:text-cg-lime disabled:opacity-40"
            >
              NEXT
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
