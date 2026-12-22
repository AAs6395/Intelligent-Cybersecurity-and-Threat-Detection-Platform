import React, { useEffect, useState } from 'react';
import { ArrowRight, Play, Workflow } from 'lucide-react';
import { api } from '../services/api';

const AGENT_PIPELINE = [
  'Supervisor Agent',
  'Security Monitoring Agent',
  'Threat Detection Agent',
  'Phishing Analysis Agent',
  'Log Analysis Agent',
  'Knowledge Retrieval Agent',
  'Risk Assessment Agent',
  'Incident Response Agent',
  'Verification Agent',
  'Report Generation Agent',
];

export const AgentsPage: React.FC = () => {
  const [desc, setDesc] = useState('Repeated SSH brute-force probes and unusual off-hours login on vpn-edge-01');
  const [runResult, setRunResult] = useState<any>(null);
  const [recentLogs, setRecentLogs] = useState<any[]>([]);
  const [running, setRunning] = useState(false);

  const loadLogs = async () => {
    const r = await api.get('/agents/logs');
    setRecentLogs(r.data.items || []);
  };

  useEffect(() => {
    loadLogs().catch(() => {});
  }, []);

  const executeWorkflow = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    try {
      const r = await api.post('/agents/analyse', {
        event_description: desc,
        network_flow: {
          source_ip: '203.0.113.45',
          destination_ip: '10.20.1.25',
          duration: 1.8,
          protocol_type: 'SSH',
          src_port: 59812,
          dst_port: 22,
          packet_count: 45,
          packet_size: 240,
          bytes_transferred: 10800,
          connection_frequency: 55,
          failed_connection_count: 24,
          traffic_rate: 6000,
          asset_criticality: 'High',
        },
      });
      setRunResult(r.data);
      await loadLogs();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Workflow className="h-6 w-6 text-sky-400" /> LangGraph Multi-Agent Workflow</h1>
        <p className="text-xs text-slate-400 mt-0.5">10 specialized defensive agents with citation verification and human-approval gates</p>
      </div>

      <div className="soc-card p-5">
        <h2 className="text-xs font-semibold uppercase text-slate-400 mb-3">Orchestration Graph</h2>
        <div className="flex flex-wrap items-center gap-2">
          {AGENT_PIPELINE.map((name, idx) => {
            const matched = runResult?.trace?.find((t: any) => t.agent_name === name);
            return (
              <React.Fragment key={name}>
                <div className={`rounded-lg border px-3 py-2 text-xs font-medium ${matched ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-slate-700 bg-slate-900 text-slate-300'}`}>
                  {idx + 1}. {name}
                </div>
                {idx < AGENT_PIPELINE.length - 1 && <ArrowRight className="h-3.5 w-3.5 text-slate-600 shrink-0" />}
              </React.Fragment>
            );
          })}
        </div>
      </div>

      <form onSubmit={executeWorkflow} className="soc-card p-5 flex flex-wrap gap-3 items-end">
        <div className="flex-1 min-w-[260px]">
          <label className="text-xs text-slate-400">Incident / Telemetry Scenario Description</label>
          <input className="soc-input mt-1" value={desc} onChange={(e) => setDesc(e.target.value)} required />
        </div>
        <button type="submit" disabled={running} className="soc-btn-primary">
          <Play className="h-4 w-4" /> {running ? 'Running 10 Agents...' : 'Run Multi-Agent Investigation'}
        </button>
      </form>

      {runResult && (
        <div className="soc-card p-5 space-y-3">
          <div className="flex justify-between items-center">
            <h2 className="text-sm font-semibold">Latest Run Trace ({runResult.steps_executed} steps · {runResult.tokens_used} est. tokens)</h2>
            <span className="text-xs font-mono text-emerald-400">{runResult.status}</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {runResult.trace.map((step: any) => (
              <div key={step.step_order} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                <div className="flex justify-between">
                  <span className="font-semibold text-sky-400">{step.step_order}. {step.agent_name}</span>
                  <span className="text-slate-500">{step.duration_ms} ms</span>
                </div>
                <p className="text-slate-300 mt-1">{step.summary}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="soc-card p-5">
        <h2 className="text-sm font-semibold mb-3">Recent Persisted Agent Execution Logs</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Agent</th>
                <th className="py-2 pr-3">Step</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Duration</th>
                <th className="py-2">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {recentLogs.slice(0, 20).map((l) => (
                <tr key={l.id}>
                  <td className="py-2 pr-3 font-medium text-sky-400">{l.agent_name}</td>
                  <td className="py-2 pr-3 font-mono">{l.step_order}</td>
                  <td className="py-2 pr-3">{l.status}</td>
                  <td className="py-2 pr-3 font-mono">{l.duration_ms} ms</td>
                  <td className="py-2 text-slate-300">{l.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
