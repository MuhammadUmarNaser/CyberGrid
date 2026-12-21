import React from 'react';

const TONE_MAP = {
  neutral: {
    border: 'border-cg-border',
    accentBar: 'bg-cg-borderBright',
    value: 'text-cg-text',
  },
  lime: {
    border: 'border-cg-border hover:border-cg-lime/60',
    accentBar: 'bg-cg-lime',
    value: 'text-cg-lime',
  },
  emerald: {
    border: 'border-cg-border hover:border-cg-emerald/60',
    accentBar: 'bg-cg-emerald',
    value: 'text-cg-emerald',
  },
  amber: {
    border: 'border-cg-border hover:border-cg-amber/60',
    accentBar: 'bg-cg-amber',
    value: 'text-cg-amber',
  },
  red: {
    border: 'border-cg-border hover:border-cg-red/60',
    accentBar: 'bg-cg-red',
    value: 'text-cg-red',
  },
};

export default function StatCard({ label, value, subtext, icon: Icon, tone = 'neutral' }) {
  const styles = TONE_MAP[tone] || TONE_MAP.neutral;

  return (
    <div
      className={`relative bg-cg-panel border ${styles.border} p-4 transition-colors duration-150`}
    >
      {/* Top crisp rectangular accent strip */}
      <div className={`absolute top-0 left-0 right-0 h-[2px] ${styles.accentBar}`} />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-cg-muted">
            {label}
          </div>
          <div className={`mt-2 font-mono text-2xl font-semibold tracking-tight ${styles.value}`}>
            {value}
          </div>
          {subtext && (
            <div className="mt-1.5 font-mono text-[11px] text-cg-dim truncate">{subtext}</div>
          )}
        </div>
        {Icon && (
          <div className="shrink-0 w-9 h-9 border border-cg-border bg-cg-elevated flex items-center justify-center text-cg-muted">
            <Icon className="w-4 h-4" strokeWidth={1.75} />
          </div>
        )}
      </div>
    </div>
  );
}
