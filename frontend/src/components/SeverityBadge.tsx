import React from 'react';

const SEVERITY_MAP: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  Low: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  Informational: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
  Resolved: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  Closed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  Contained: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
  'Awaiting approval': 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  'Under investigation': 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  Detected: 'bg-red-500/15 text-red-400 border-red-500/30',
  'False positive': 'bg-slate-500/15 text-slate-400 border-slate-500/30',
};

export const SeverityBadge: React.FC<{ value: string }> = ({ value }) => {
  const cls = SEVERITY_MAP[value] || 'bg-slate-500/15 text-slate-300 border-slate-600/30';
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${cls}`}>
      {value}
    </span>
  );
};
