import React, { useEffect, useState } from 'react';
import { Save, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import StatusBadge from '../components/StatusBadge.jsx';
import {
  fetchSettings,
  updateSettings,
  getConfiguredApiBaseUrl,
  setConfiguredApiBaseUrl,
  extractApiError,
} from '../services/api.js';

export default function SettingsPage({ onSettingsUpdated }) {
  const [apiUrl, setApiUrl] = useState(getConfiguredApiBaseUrl());
  const [defaultMode, setDefaultMode] = useState('sequential');
  const [defaultWorkers, setDefaultWorkers] = useState(4);
  const [rules, setRules] = useState({
    failed_login_threshold: 5,
    window_minutes: 5,
    burst_threshold: 15,
    compromise_after_failures: 3,
  });
  const [appInfo, setAppInfo] = useState(null);
  const [mpiStatus, setMpiStatus] = useState(null);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  useEffect(() => {
    const load = async () => {
      try {
        const res = await fetchSettings();
        setDefaultMode(res.settings.default_mode);
        setDefaultWorkers(res.settings.default_workers);
        setRules(res.settings.rules);
        setAppInfo(res.app);
        setMpiStatus(res.mpi_status);
      } catch (err) {
        setErrorMsg(extractApiError(err));
      }
    };
    load();
  }, []);

  const handleSave = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    setSuccessMsg('');
    setSaving(true);
    try {
      setConfiguredApiBaseUrl(apiUrl);
      await updateSettings({
        default_mode: defaultMode,
        default_workers: Number(defaultWorkers),
        rules: {
          failed_login_threshold: Number(rules.failed_login_threshold),
          window_minutes: Number(rules.window_minutes),
          burst_threshold: Number(rules.burst_threshold),
          compromise_after_failures: Number(rules.compromise_after_failures),
        },
      });
      if (onSettingsUpdated) onSettingsUpdated();
      setSuccessMsg('Settings validated and saved.');
    } catch (err) {
      setErrorMsg(extractApiError(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={handleSave} className="space-y-5 max-w-4xl">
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

      {/* Backend Connection & Defaults */}
      <div className="cg-panel p-5 space-y-4 font-mono">
        <div className="text-xs uppercase tracking-[0.14em] text-cg-text pb-2.5 border-b border-cg-border">
          API Connection & Default Execution
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <label className="block md:col-span-2">
            <span className="text-[10px] uppercase text-cg-dim">Backend API Base URL</span>
            <input
              type="text"
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              placeholder="/api or http://127.0.0.1:5000/api"
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            />
          </label>

          <label className="block">
            <span className="text-[10px] uppercase text-cg-dim">Default Processing Mode</span>
            <select
              value={defaultMode}
              onChange={(e) => setDefaultMode(e.target.value)}
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            >
              <option value="sequential">Sequential</option>
              <option value="multiprocessing">Multiprocessing</option>
              <option value="distributed">Distributed TCP/RPC</option>
              <option value="mpi" disabled={!mpiStatus?.available}>
                MPI ({mpiStatus?.available ? 'Available' : 'Unavailable'})
              </option>
            </select>
          </label>

          <label className="block">
            <span className="text-[10px] uppercase text-cg-dim">Default Worker / Rank Count</span>
            <input
              type="number"
              min={1}
              max={12}
              value={defaultWorkers}
              onChange={(e) => setDefaultWorkers(e.target.value)}
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            />
          </label>
        </div>
      </div>

      {/* Default Threat Detection Rules */}
      <div className="cg-panel p-5 space-y-4 font-mono">
        <div className="text-xs uppercase tracking-[0.14em] text-cg-text pb-2.5 border-b border-cg-border">
          Rule-Based Threat Detection Thresholds
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="block">
            <span className="text-[10px] uppercase text-cg-dim">Failed Login Threshold (2–1000)</span>
            <input
              type="number"
              min={2}
              max={1000}
              value={rules.failed_login_threshold}
              onChange={(e) => setRules({ ...rules, failed_login_threshold: e.target.value })}
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            />
          </label>
          <label className="block">
            <span className="text-[10px] uppercase text-cg-dim">Sliding Window Minutes (1–1440)</span>
            <input
              type="number"
              min={1}
              max={1440}
              value={rules.window_minutes}
              onChange={(e) => setRules({ ...rules, window_minutes: e.target.value })}
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            />
          </label>
          <label className="block">
            <span className="text-[10px] uppercase text-cg-dim">Burst Frequency Threshold (3–5000)</span>
            <input
              type="number"
              min={3}
              max={5000}
              value={rules.burst_threshold}
              onChange={(e) => setRules({ ...rules, burst_threshold: e.target.value })}
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            />
          </label>
          <label className="block">
            <span className="text-[10px] uppercase text-cg-dim">Prior Failures Before Success (1–500)</span>
            <input
              type="number"
              min={1}
              max={500}
              value={rules.compromise_after_failures}
              onChange={(e) => setRules({ ...rules, compromise_after_failures: e.target.value })}
              className="mt-1 w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:outline-none focus:border-cg-lime"
            />
          </label>
        </div>

        <button
          type="submit"
          disabled={saving}
          className="px-5 py-2.5 bg-cg-lime text-cg-bg font-mono text-xs font-bold uppercase tracking-[0.14em] hover:bg-cg-limeDim disabled:opacity-50 inline-flex items-center gap-2"
        >
          <Save className="w-4 h-4" />
          <span>{saving ? 'SAVING...' : 'SAVE SETTINGS'}</span>
        </button>
      </div>

      {/* Application Metadata (Non-Sensitive Only) */}
      <div className="cg-panel p-5 font-mono text-xs space-y-3">
        <div className="text-xs uppercase tracking-[0.14em] text-cg-text pb-2 border-b border-cg-border flex items-center gap-2">
          <Info className="w-4 h-4 text-cg-emerald" />
          <span>Application Information</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
          <div className="flex justify-between bg-cg-bg border border-cg-border p-2.5">
            <span className="text-cg-dim">VERSION</span>
            <span className="text-cg-lime">{appInfo?.version || '3.0.0-phase3'}</span>
          </div>
          <div className="flex justify-between bg-cg-bg border border-cg-border p-2.5">
            <span className="text-cg-dim">MAX UPLOAD</span>
            <span className="text-cg-text">{appInfo?.max_upload_mb ?? 25} MB</span>
          </div>
          <div className="flex justify-between bg-cg-bg border border-cg-border p-2.5">
            <span className="text-cg-dim">ALLOWED FORMATS</span>
            <span className="text-cg-text uppercase">
              {(appInfo?.allowed_extensions || ['csv', 'txt']).join(', ')}
            </span>
          </div>
          <div className="flex justify-between items-center bg-cg-bg border border-cg-border p-2.5">
            <span className="text-cg-dim">MPI STATUS</span>
            <StatusBadge
              label={mpiStatus?.available ? 'AVAILABLE' : 'UNAVAILABLE'}
              variant={mpiStatus?.available ? 'ACTIVE' : 'ERROR'}
            />
          </div>
        </div>
        <div className="text-[10px] text-cg-dim">
          Theme: CyberGrid Dark Command Center (#080B09 / #A3FF12 / #00B86B). No secrets or environment credentials are exposed by the API.
        </div>
      </div>
    </form>
  );
}
