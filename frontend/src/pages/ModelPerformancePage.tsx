import React, { useEffect, useState } from 'react';
import { Cpu } from 'lucide-react';
import { api } from '../services/api';

export const ModelPerformancePage: React.FC = () => {
  const [metrics, setMetrics] = useState<any>(null);

  useEffect(() => {
    api.get('/ml/metrics').then((r) => setMetrics(r.data)).catch(() => {});
  }, []);

  if (!metrics) return <div className="soc-card p-6 text-slate-400">Loading measured ML evaluation metrics...</div>;

  const evals = metrics.evaluations || [];
  const grouped: Record<string, any[]> = {};
  evals.forEach((e: any) => {
    grouped[e.module_name] = grouped[e.module_name] || [];
    grouped[e.module_name].push(e);
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Cpu className="h-6 w-6 text-cyan-400" /> ML &amp; Deep Learning Performance</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Actual measured evaluation metrics (Accuracy, Precision, Recall, F1, Macro F1, ROC-AUC, PR-AUC, FPR, Latency)
        </p>
      </div>

      {Object.entries(grouped).map(([mod, rows]) => (
        <div key={mod} className="soc-card p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-sky-400">{mod.replace('_', ' ')}</h2>
            <span className="text-xs text-slate-400">Dataset: {rows[0]?.dataset_source}</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 uppercase text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Algorithm</th>
                  <th className="py-2 pr-3">Selected</th>
                  <th className="py-2 pr-3">Accuracy</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1</th>
                  <th className="py-2 pr-3">ROC-AUC</th>
                  <th className="py-2 pr-3">PR-AUC</th>
                  <th className="py-2 pr-3">FPR</th>
                  <th className="py-2">Latency (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {rows.map((r) => (
                  <tr key={r.algorithm}>
                    <td className="py-2.5 pr-3 font-sans font-medium text-white">{r.algorithm}</td>
                    <td className="py-2.5 pr-3">{r.is_active ? <span className="text-emerald-400 font-sans font-semibold">Active</span> : '—'}</td>
                    <td className="py-2.5 pr-3">{r.accuracy}</td>
                    <td className="py-2.5 pr-3">{r.precision}</td>
                    <td className="py-2.5 pr-3">{r.recall}</td>
                    <td className="py-2.5 pr-3 text-sky-400">{r.macro_f1 ?? r.f1_score}</td>
                    <td className="py-2.5 pr-3">{r.roc_auc ?? '—'}</td>
                    <td className="py-2.5 pr-3">{r.pr_auc ?? '—'}</td>
                    <td className="py-2.5 pr-3 text-orange-400">{r.false_positive_rate}</td>
                    <td className="py-2.5">{r.latency_ms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ))}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {(metrics.metadata?.charts || []).map((chart: string) => (
          <div key={chart} className="soc-card p-4">
            <p className="text-xs font-semibold text-slate-300 mb-2">{chart}</p>
            <img src={`/api/ml/charts/${chart}`} alt={chart} className="w-full rounded-lg border border-slate-800 bg-white" />
          </div>
        ))}
      </div>
    </div>
  );
};
