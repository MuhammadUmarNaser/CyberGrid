import React from 'react';

const BAR_COLORS = {
  lime: 'bg-cg-lime',
  emerald: 'bg-cg-emerald',
  amber: 'bg-cg-amber',
  red: 'bg-cg-red',
};

export default function ProgressBar({ value = 0, label, rightText, tone = 'lime', height = 'h-2' }) {
  const clamped = Math.max(0, Math.min(100, Number(value) || 0));
  const fill = BAR_COLORS[tone] || BAR_COLORS.lime;

  return (
    <div className="w-full">
      {(label || rightText) && (
        <div className="flex items-center justify-between gap-2 mb-1.5 font-mono text-[11px]">
          <span className="text-cg-muted uppercase tracking-[0.08em]">{label}</span>
          <span className="text-cg-text">{rightText ?? `${clamped.toFixed(0)}%`}</span>
        </div>
      )}
      <div className={`w-full ${height} bg-cg-bg border border-cg-border overflow-hidden`}>
        <div
          className={`h-full ${fill} transition-all duration-300`}
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}
