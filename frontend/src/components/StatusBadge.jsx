import React from 'react';

const VARIANT_STYLES = {
  CRITICAL: 'border-cg-red/70 bg-cg-red/10 text-cg-red',
  HIGH: 'border-cg-amber/70 bg-cg-amber/10 text-cg-amber',
  MEDIUM: 'border-yellow-500/60 bg-yellow-500/10 text-yellow-400',
  LOW: 'border-cg-emerald/60 bg-cg-emerald/10 text-cg-emerald',
  ACTIVE: 'border-cg-lime/70 bg-cg-lime/10 text-cg-lime',
  COMPLETED: 'border-cg-lime/70 bg-cg-lime/10 text-cg-lime',
  PROCESSING: 'border-cg-amber/70 bg-cg-amber/10 text-cg-amber',
  IDLE: 'border-cg-borderBright bg-cg-elevated text-cg-muted',
  PLANNED: 'border-cg-border bg-cg-elevated text-cg-dim',
  ERROR: 'border-cg-red/70 bg-cg-red/10 text-cg-red',
  SAMPLE: 'border-cg-emerald/60 bg-cg-emerald/10 text-cg-emerald',
  UPLOAD: 'border-cg-lime/50 bg-cg-lime/10 text-cg-lime',
};

const SQUARE_DOT_STYLES = {
  CRITICAL: 'bg-cg-red',
  HIGH: 'bg-cg-amber',
  MEDIUM: 'bg-yellow-400',
  LOW: 'bg-cg-emerald',
  ACTIVE: 'bg-cg-lime',
  COMPLETED: 'bg-cg-lime',
  PROCESSING: 'bg-cg-amber',
  IDLE: 'bg-cg-muted',
  PLANNED: 'bg-cg-dim',
  ERROR: 'bg-cg-red',
  SAMPLE: 'bg-cg-emerald',
  UPLOAD: 'bg-cg-lime',
};

export default function StatusBadge({ label, variant, showSquare = true }) {
  const key = (variant || label || 'IDLE').toUpperCase();
  const boxClass = VARIANT_STYLES[key] || VARIANT_STYLES.IDLE;
  const sqClass = SQUARE_DOT_STYLES[key] || SQUARE_DOT_STYLES.IDLE;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 border font-mono text-[10px] font-semibold uppercase tracking-[0.12em] whitespace-nowrap ${boxClass}`}
    >
      {showSquare && <span className={`w-1.5 h-1.5 shrink-0 ${sqClass}`} />}
      {label}
    </span>
  );
}
