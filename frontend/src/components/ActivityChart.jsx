import React from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';

function CyberTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) return null;

  return (
    <div className="bg-cg-bg border border-cg-lime/60 px-3 py-2 font-mono text-[11px] shadow-none">
      <div className="text-cg-lime font-semibold mb-1 border-b border-cg-border pb-1">
        TIME BUCKET // {label}
      </div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="flex items-center justify-between gap-4 py-0.5">
          <span className="text-cg-muted">{entry.name}:</span>
          <span style={{ color: entry.color }} className="font-semibold">
            {entry.value}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function ActivityChart({ timeline = [] }) {
  if (!timeline || timeline.length === 0) {
    return (
      <div className="h-[260px] flex items-center justify-center border border-dashed border-cg-border bg-cg-bg/50 font-mono text-xs text-cg-dim">
        NO ACTIVITY DATA // RUN LOG ANALYSIS TO POPULATE TELEMETRY
      </div>
    );
  }

  return (
    <div className="h-[260px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={timeline} margin={{ top: 8, right: 12, left: -10, bottom: 0 }}>
          <CartesianGrid stroke="#1d2823" strokeDasharray="2 4" vertical={false} />
          <XAxis
            dataKey="label"
            tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }}
            axisLine={{ stroke: '#1d2823' }}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: '#7c8a83', fontSize: 10, fontFamily: 'JetBrains Mono' }}
            axisLine={{ stroke: '#1d2823' }}
            tickLine={false}
          />
          <Tooltip content={<CyberTooltip />} cursor={{ fill: 'rgba(163, 255, 18, 0.05)' }} />
          <Bar
            dataKey="total_logs"
            name="Total Logs"
            fill="#065f46"
            stroke="#10b981"
            strokeWidth={1}
            maxBarSize={26}
          />
          <Bar
            dataKey="failed_attempts"
            name="Failed Attempts"
            fill="#ef4444"
            fillOpacity={0.75}
            maxBarSize={26}
          />
          <Line
            type="monotone"
            dataKey="threats"
            name="Threats Flagged"
            stroke="#a3ff12"
            strokeWidth={2}
            dot={{ r: 3, fill: '#a3ff12', stroke: '#060807', strokeWidth: 1 }}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
