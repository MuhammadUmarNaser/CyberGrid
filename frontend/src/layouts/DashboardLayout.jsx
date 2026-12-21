import React, { useEffect, useState } from 'react';
import {
  Activity,
  FileSearch,
  Server,
  Gauge,
  ShieldAlert,
  FileSpreadsheet,
  Settings,
  Menu,
  X,
  PanelLeftClose,
  PanelLeftOpen,
  User,
  BrainCircuit,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';

const NAV_ITEMS = [
  { id: 'overview', label: 'System Overview', icon: Activity },
  { id: 'analysis', label: 'Log Analysis', icon: FileSearch },
  { id: 'nodes', label: 'Distributed Nodes', icon: Server },
  { id: 'performance', label: 'Performance', icon: Gauge },
  { id: 'intelligence', label: 'Threat Intel', icon: ShieldAlert },
  { id: 'ai', label: 'AI Intelligence', icon: BrainCircuit },
  { id: 'reports', label: 'Reports', icon: FileSpreadsheet },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const HEADER_TITLES = {
  overview: 'SYSTEM OVERVIEW',
  analysis: 'LOG ANALYSIS CONSOLE',
  nodes: 'DISTRIBUTED NODES // MASTER-WORKER',
  performance: 'PERFORMANCE MONITORING',
  intelligence: 'THREAT INTELLIGENCE',
  ai: 'HYBRID AI INTELLIGENCE CENTER',
  reports: 'REPORTS & CSV EXPORT',
  settings: 'SYSTEM SETTINGS',
};

export default function DashboardLayout({
  activeTab,
  onSelectTab,
  apiHealth,
  systemInfo,
  systemStatus = 'IDLE',
  children,
}) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [clock, setClock] = useState(() => new Date());

  useEffect(() => {
    const timer = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const backendOnline = apiHealth?.status === 'ok';
  const mpiReady = systemInfo?.mpi_status?.available;
  const formattedTime = clock.toLocaleString('en-GB', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });

  return (
    <div className="min-h-screen cg-grid-bg flex flex-col lg:flex-row">
      {mobileOpen && (
        <div
          className="fixed inset-0 bg-black/70 z-30 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Collapsible Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 shrink-0 bg-cg-bg border-r border-cg-border flex flex-col transition-all duration-200 ${
          collapsed ? 'lg:w-[68px] w-64' : 'w-64'
        } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
      >
        {/* Brand Header */}
        <div className="h-16 px-4 border-b border-cg-border flex items-center justify-between gap-2">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 shrink-0 border border-cg-lime bg-cg-bg grid grid-cols-2 gap-[2px] p-[5px]">
              <span className="bg-cg-lime" />
              <span className="bg-cg-emeraldDeep" />
              <span className="bg-cg-emeraldDeep" />
              <span className="bg-cg-lime" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="font-mono text-sm font-bold tracking-[0.2em] text-cg-text leading-none">
                  CYBERGRID
                </div>
                <div className="font-mono text-[9px] tracking-[0.16em] text-cg-lime mt-1 truncate">
                  COMP-460L // PDC LAB
                </div>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="lg:hidden text-cg-muted hover:text-cg-text"
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 p-2.5 space-y-1">
          {!collapsed && (
            <div className="px-2 pb-2 pt-1 font-mono text-[10px] uppercase tracking-[0.16em] text-cg-dim">
              Command Modules
            </div>
          )}
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isSelected = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={item.label}
                onClick={() => {
                  onSelectTab(item.id);
                  setMobileOpen(false);
                }}
                className={`w-full flex items-center ${
                  collapsed ? 'lg:justify-center px-2' : 'justify-between px-3'
                } py-2.5 border text-left font-mono text-xs transition-colors ${
                  isSelected
                    ? 'border-cg-lime/60 bg-cg-lime/10 text-cg-lime cg-lime-glow'
                    : 'border-transparent text-cg-muted hover:text-cg-text hover:bg-cg-panel hover:border-cg-border'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" strokeWidth={1.75} />
                  {!collapsed && <span className="truncate">{item.label}</span>}
                </span>
                {!collapsed && isSelected && <span className="w-1.5 h-1.5 bg-cg-lime shrink-0" />}
              </button>
            );
          })}
        </nav>

        {/* Bottom Runtime Spec & Collapse Toggle */}
        <div className="p-2.5 border-t border-cg-border space-y-2">
          {!collapsed && (
            <div className="bg-cg-panel border border-cg-border p-3 font-mono text-[10px] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-cg-dim uppercase">Release</span>
                <span className="text-cg-lime font-semibold">PHASE 3 FINAL</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-cg-dim uppercase">Engines</span>
                <span className="text-cg-text">{mpiReady ? '4 / 4 READY' : '3 / 4 READY'}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-cg-dim uppercase">Host Cores</span>
                <span className="text-cg-text">{systemInfo?.cpu_count ?? '--'}</span>
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((prev) => !prev)}
            className="hidden lg:flex w-full items-center justify-center gap-2 py-2 border border-cg-border bg-cg-panel text-cg-muted hover:text-cg-lime hover:border-cg-lime/60 font-mono text-[10px] uppercase transition-colors"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? (
              <PanelLeftOpen className="w-4 h-4" />
            ) : (
              <>
                <PanelLeftClose className="w-3.5 h-3.5" />
                <span>Collapse</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-4 lg:px-6 bg-cg-bg/95 border-b border-cg-border flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 border border-cg-border text-cg-muted hover:text-cg-lime"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-cg-dim truncate">
                Distributed Cybersecurity Log Analysis
              </div>
              <h1 className="font-mono text-sm sm:text-base font-semibold tracking-wide text-cg-text truncate">
                {HEADER_TITLES[activeTab] || 'CYBERGRID'}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0 font-mono text-[11px]">
            <div className="hidden xl:flex items-center gap-2 border border-cg-border bg-cg-panel px-2.5 py-1 text-cg-muted">
              <span>{formattedTime}</span>
            </div>
            <div className="hidden md:flex items-center gap-2 border border-cg-border bg-cg-panel px-2.5 py-1">
              <span className="text-cg-dim">SYS</span>
              <StatusBadge
                label={backendOnline ? systemStatus : 'DISCONNECTED'}
                variant={backendOnline ? systemStatus : 'ERROR'}
              />
            </div>
            <div className="flex items-center gap-2 border border-cg-border bg-cg-panel px-2.5 py-1">
              <span className="text-cg-dim hidden sm:inline">API</span>
              <StatusBadge
                label={backendOnline ? 'ONLINE' : 'OFFLINE'}
                variant={backendOnline ? 'ACTIVE' : 'ERROR'}
              />
            </div>
            <div
              className="hidden sm:flex items-center justify-center w-8 h-8 border border-cg-border bg-cg-panel text-cg-muted"
              title="Analyst Operator Session"
            >
              <User className="w-4 h-4" />
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
