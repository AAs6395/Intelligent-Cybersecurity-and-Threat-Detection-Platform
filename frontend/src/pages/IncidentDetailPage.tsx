import React, { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { Check, MessageSquare, ShieldCheck, Workflow, X } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { SeverityBadge } from '../components/SeverityBadge';

export const IncidentDetailPage: React.FC = () => {
  const { id } = useParams();
  const { hasPermission } = useAuth();
  const [incident, setIncident] = useState<any>(null);
  const [comment, setComment] = useState('');
  const [agentRun, setAgentRun] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  const load = async () => {
    const r = await api.get(`/incidents/${id}`);
    setIncident(r.data);
  };

  useEffect(() => {
    load().catch(() => {});
  }, [id]);

  const runInvestigation = async () => {
    setBusy(true);
    setMsg('');
    try {
      const r = await api.post(`/incidents/${id}/investigate`);
      setIncident(r.data.incident);
      setAgentRun(r.data.agent_workflow);
      setMsg('10-Agent LangGraph investigation completed.');
    } finally {
      setBusy(false);
    }
  };

  const updateStatus = async (status: string) => {
    await api.patch(`/incidents/${id}`, { status });
    await load();
  };

  const decideApproval = async (decision: 'Approved' | 'Rejected') => {
    await api.post(`/incidents/${id}/approve`, { decision, review_note: `${decision} via SOC console` });
    await load();
    setMsg(`Containment recommendation ${decision.toLowerCase()}.`);
  };

  const addComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!comment.trim()) return;
    await api.post(`/incidents/${id}/comments`, { comment });
    setComment('');
    await load();
  };

  if (!incident) return <div className="soc-card p-6 text-slate-400">Loading incident details...</div>;

  return (
    <div className="space-y-6">
      <div className="soc-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-sky-400">{incident.incident_code}</span>
            <SeverityBadge value={incident.severity} />
            <SeverityBadge value={incident.status} />
          </div>
          <h1 className="text-xl font-bold mt-2">{incident.title}</h1>
          <p className="text-sm text-slate-400 mt-1">{incident.description}</p>
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          {hasPermission('incidents:investigate') && (
            <button onClick={runInvestigation} disabled={busy} className="soc-btn-primary">
              <Workflow className="h-4 w-4" /> {busy ? 'Investigating...' : 'Run AI Investigation'}
            </button>
          )}
          {hasPermission('incidents:update') && (
            <select
              className="soc-input w-44"
              value={incident.status}
              onChange={(e) => updateStatus(e.target.value)}
            >
              {['Detected', 'Under investigation', 'Awaiting approval', 'Contained', 'Resolved', 'Closed', 'False positive'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          )}
        </div>
      </div>

      {msg && <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-xs text-sky-300">{msg}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 space-y-6">
          <div className="soc-card p-5 space-y-3">
            <h2 className="text-sm font-semibold">Evidence &amp; AI Recommendations</h2>
            <div>
              <p className="text-xs uppercase text-slate-400 mb-1">Affected Assets</p>
              <p className="text-sm text-slate-200">{(incident.affected_assets || []).join(', ') || 'None recorded'}</p>
            </div>
            <div>
              <p className="text-xs uppercase text-slate-400 mb-1">Supporting Evidence</p>
              <ul className="list-disc pl-5 text-sm text-slate-300 space-y-1">
                {(incident.supporting_evidence || []).map((e: string, i: number) => <li key={i}>{e}</li>)}
              </ul>
            </div>
            <div>
              <p className="text-xs uppercase text-slate-400 mb-1">Defensive Recommendations (Human Approval Required for Actions)</p>
              <ul className="list-disc pl-5 text-sm text-cyan-300 space-y-1">
                {(incident.ai_recommendations || []).map((r: string, i: number) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>

          {hasPermission('incidents:approve') && (
            <div className="soc-card p-5 flex flex-wrap items-center justify-between gap-3 border-orange-500/30">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="h-5 w-5 text-orange-400" />
                <div>
                  <p className="text-sm font-semibold">Administrator Containment Approval</p>
                  <p className="text-xs text-slate-400">High-impact actions require explicit Security Administrator approval.</p>
                </div>
              </div>
              <div className="flex gap-2">
                <button onClick={() => decideApproval('Approved')} className="soc-btn-primary bg-emerald-600 hover:bg-emerald-500">
                  <Check className="h-4 w-4" /> Approve Containment
                </button>
                <button onClick={() => decideApproval('Rejected')} className="soc-btn-secondary text-red-400">
                  <X className="h-4 w-4" /> Reject
                </button>
              </div>
            </div>
          )}

          {agentRun && (
            <div className="soc-card p-5 space-y-3">
              <h2 className="text-sm font-semibold">Multi-Agent Execution Trace ({agentRun.steps_executed} steps)</h2>
              <div className="space-y-2">
                {agentRun.trace.map((st: any) => (
                  <div key={st.step_order} className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5 text-xs">
                    <div className="flex justify-between">
                      <span className="font-semibold text-sky-400">{st.step_order}. {st.agent_name}</span>
                      <span className="text-slate-500">{st.status} · {st.duration_ms} ms</span>
                    </div>
                    <p className="text-slate-300 mt-1">{st.summary}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 space-y-6">
          <div className="soc-card p-5 space-y-3">
            <h2 className="text-sm font-semibold">Incident Timeline</h2>
            <div className="space-y-2.5 max-h-72 overflow-y-auto">
              {(incident.timeline || []).map((t: any) => (
                <div key={t.id} className="border-l-2 border-sky-500/40 pl-3 text-xs">
                  <p className="font-semibold text-slate-200">{t.action} <span className="text-slate-500">by {t.actor}</span></p>
                  <p className="text-slate-400">{t.details}</p>
                  <p className="text-[10px] text-slate-500 mt-0.5">{new Date(t.created_at).toLocaleString()}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="soc-card p-5 space-y-3">
            <h2 className="text-sm font-semibold flex items-center gap-2"><MessageSquare className="h-4 w-4 text-sky-400" /> Analyst Notes</h2>
            <div className="space-y-2 max-h-52 overflow-y-auto">
              {(incident.comments || []).map((c: any) => (
                <div key={c.id} className="rounded-lg bg-slate-950/60 border border-slate-800 p-2.5 text-xs">
                  <p className="font-semibold text-slate-200">{c.author_name}</p>
                  <p className="text-slate-300 mt-0.5">{c.comment}</p>
                </div>
              ))}
            </div>
            <form onSubmit={addComment} className="flex gap-2">
              <input placeholder="Add investigation note..." className="soc-input" value={comment} onChange={(e) => setComment(e.target.value)} />
              <button type="submit" className="soc-btn-primary">Post</button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
};
