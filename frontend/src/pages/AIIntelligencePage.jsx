import React, { useEffect, useMemo, useState } from 'react';
import { BrainCircuit, Play, RefreshCw, AlertTriangle, ShieldCheck, Info } from 'lucide-react';
import { fetchMLStatus, runMLAnalysis, extractApiError } from '../services/api.js';

function Metric({ label, value, accent = 'text-cg-lime' }) {
  return <div className="cg-panel p-3"><div className="font-mono text-[10px] uppercase tracking-wider text-cg-dim">{label}</div><div className={`font-mono text-xl font-semibold mt-1 ${accent}`}>{value}</div></div>;
}

export default function AIIntelligencePage({ datasets = [] }) {
  const [datasetId, setDatasetId] = useState('');
  const [contamination, setContamination] = useState(0.08);
  const [status, setStatus] = useState(null);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!datasetId && datasets.length) {
      const preferred = datasets.find((d) => d.dataset_id === 'BENCH-CSV-20K') || datasets[0];
      setDatasetId(preferred.dataset_id);
    }
  }, [datasets, datasetId]);

  useEffect(() => {
    fetchMLStatus().then(setStatus).catch((e) => setError(extractApiError(e)));
  }, []);

  const run = async () => {
    if (!datasetId) return;
    setBusy(true); setError(''); setResult(null);
    try { setResult(await runMLAnalysis({ datasetId, contamination })); }
    catch (e) { setError(extractApiError(e)); }
    finally { setBusy(false); }
  };
  const anomalies = useMemo(() => result?.anomalies || [], [result]);

  return <div className="space-y-5">
    <div className="cg-panel p-4 border-l-2 border-l-cg-lime">
      <div className="flex items-center gap-2 text-cg-lime font-mono text-xs uppercase tracking-widest"><BrainCircuit className="w-4 h-4"/> Hybrid AI Intelligence Center</div>
      <p className="text-xs text-cg-muted mt-2 leading-relaxed">Three complementary models score IP-level authentication behaviour. Isolation Forest and LOF detect dataset-relative outliers; Random Forest provides a supervised demonstration classification using reproducible synthetic feature profiles.</p>
    </div>

    {error && <div className="border border-cg-red/70 bg-cg-red/10 px-4 py-3 flex gap-2 text-cg-red text-xs font-mono"><AlertTriangle className="w-4 h-4 shrink-0"/>{error}</div>}

    <div className="cg-panel p-4 space-y-4">
      <div className="font-mono text-xs uppercase text-cg-text border-b border-cg-border pb-3">Analysis Configuration</div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <label className="block md:col-span-2"><span className="block text-[10px] text-cg-dim uppercase mb-1.5 font-mono">Dataset</span>
          <select value={datasetId} onChange={(e)=>setDatasetId(e.target.value)} className="w-full bg-cg-bg border border-cg-border px-3 py-2 text-xs text-cg-text focus:border-cg-lime outline-none">
            {datasets.map(d=><option key={d.dataset_id} value={d.dataset_id}>{d.filename} ({d.preview_stats?.parsed_records ?? '?'} records)</option>)}
          </select>
        </label>
        <label><span className="block text-[10px] text-cg-dim uppercase mb-1.5 font-mono">Expected anomaly ratio: {(contamination*100).toFixed(0)}%</span>
          <input type="range" min="0.01" max="0.25" step="0.01" value={contamination} onChange={(e)=>setContamination(Number(e.target.value))} className="w-full accent-lime-400 mt-2"/>
        </label>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-[10px] text-cg-dim font-mono">MODEL STATUS: {status?.available ? 'READY' : 'CHECKING'} // VERSION {status?.version || '—'}</div>
        <button onClick={run} disabled={busy || !datasetId} className="px-5 py-2.5 bg-cg-lime text-cg-bg font-mono text-xs font-bold tracking-wider hover:bg-cg-limeDim disabled:opacity-50 inline-flex items-center gap-2">
          {busy ? <><RefreshCw className="w-4 h-4 animate-spin"/> ANALYZING...</> : <><Play className="w-4 h-4"/> RUN HYBRID ML ANALYSIS</>}
        </button>
      </div>
    </div>

    <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
      <Metric label="IPs Scored" value={result?.records_scored?.toLocaleString() ?? '—'}/>
      <Metric label="Anomalies" value={result?.anomaly_count?.toLocaleString() ?? '—'} accent="text-cg-amber"/>
      <Metric label="Inference Time" value={result ? `${result.inference_time_ms} ms` : '—'}/>
      <Metric label="Model Ensemble" value="03" accent="text-cg-emerald"/>
    </div>

    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
      {[
        ['ISOLATION FOREST','Unsupervised','IsolationForest'],
        ['LOCAL OUTLIER FACTOR','Unsupervised','LocalOutlierFactor'],
        ['RANDOM FOREST','Supervised demo','RandomForestClassifier'],
      ].map(([name,kind,model])=><div key={name} className="cg-panel p-4"><div className="flex items-center justify-between"><div className="font-mono text-[11px] text-cg-text font-semibold">{name}</div><ShieldCheck className="w-4 h-4 text-cg-emerald"/></div><div className="text-[10px] text-cg-dim mt-1">{kind}</div><div className="text-[10px] text-cg-muted mt-3">{model}</div><div className="font-mono text-xs text-cg-lime mt-2">Flagged: {result?.models?.[name === 'ISOLATION FOREST' ? 'isolation_forest' : name === 'LOCAL OUTLIER FACTOR' ? 'local_outlier_factor' : 'random_forest']?.flagged ?? '—'}</div></div>)}
    </div>

    <div className="cg-panel p-4">
      <div className="flex flex-wrap justify-between items-center gap-2 border-b border-cg-border pb-3 mb-3"><div className="font-mono text-xs uppercase tracking-wider">Ranked Behavioural Findings</div><span className="text-[10px] text-cg-dim font-mono">{anomalies.length} SOURCE IPs</span></div>
      {!result ? <div className="text-xs text-cg-dim font-mono py-8 text-center">SELECT A DATASET AND RUN HYBRID ML ANALYSIS</div> : <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="text-[10px] text-cg-dim uppercase font-mono"><tr><th className="py-2 pr-3">Source IP</th><th className="py-2 pr-3">Hybrid Score</th><th className="py-2 pr-3">Severity</th><th className="py-2 pr-3">Models Triggered</th><th className="py-2">Failed Events</th></tr></thead><tbody>{anomalies.slice(0,50).map((a)=><tr key={a.source_ip} className="border-t border-cg-border/70"><td className="py-2 pr-3 font-mono text-cg-lime">{a.source_ip}</td><td className="py-2 pr-3 font-mono">{a.hybrid_score.toFixed(1)}%</td><td className={`py-2 pr-3 font-mono ${a.severity==='HIGH'?'text-cg-red':a.severity==='MEDIUM'?'text-cg-amber':'text-cg-muted'}`}>{a.severity}</td><td className="py-2 pr-3 text-cg-muted">{a.models_triggered.join(', ') || 'None'}</td><td className="py-2 font-mono">{a.features.failed_count}</td></tr>)}</tbody></table></div>}
    </div>
    <div className="cg-panel p-3 flex gap-2 text-[10px] text-cg-muted leading-relaxed"><Info className="w-4 h-4 text-cg-emerald shrink-0"/>{result?.notice || 'ML outputs are decision-support signals, not proof of compromise. Validate findings against log evidence and the existing rule engine.'}</div>
  </div>;
}
