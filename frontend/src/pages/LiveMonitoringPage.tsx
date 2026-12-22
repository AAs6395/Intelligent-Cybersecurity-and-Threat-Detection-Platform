import React, { useEffect, useRef, useState } from 'react';
import { Activity, Pause, Play, Radio, Square, StepForward } from 'lucide-react';
import { api, getWsUrl } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

export const LiveMonitoringPage: React.FC = () => {
  const [simStatus, setSimStatus] = useState<any>({ state: 'stopped', events_emitted: 0 });
  const [feed, setFeed] = useState<any[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  const loadInitial = async () => {
    const [st, evs] = await Promise.all([api.get('/simulator/status'), api.get('/events?page_size=20')]);
    setSimStatus(st.data);
    setFeed(evs.data.items || []);
  };

  useEffect(() => {
    loadInitial().catch(() => {});
    const ws = new WebSocket(getWsUrl());
    wsRef.current = ws;
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'security_event' && msg.event) {
          setFeed((prev) => [msg.event, ...prev].slice(0, 40));
          setSimStatus((s: any) => ({ ...s, events_emitted: (s.events_emitted || 0) + 1 }));
        }
      } catch {}
    };
    return () => ws.close();
  }, []);

  const controlSim = async (action: 'start' | 'pause' | 'stop' | 'step') => {
    const res = await api.post(`/simulator/${action}`);
    if (action === 'step' && res.data?.event) {
      setFeed((prev) => [res.data.event, ...prev].slice(0, 40));
      const st = await api.get('/simulator/status');
      setSimStatus(st.data);
    } else {
      setSimStatus(res.data);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Live Security Monitoring</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Controlled synthetic telemetry stream (never generates real attacks or external traffic)
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 border ${wsConnected ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400' : 'border-amber-500/30 bg-amber-500/10 text-amber-400'}`}>
            <Radio className="h-3.5 w-3.5" /> {wsConnected ? 'WebSocket Connected' : 'WebSocket Reconnecting'}
          </span>
        </div>
      </div>

      <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Activity className="h-5 w-5 text-sky-400" />
          <div>
            <p className="text-sm font-semibold">Controlled Event Simulator: <span className="uppercase text-sky-400">{simStatus.state}</span></p>
            <p className="text-xs text-slate-400">Events emitted this session: {simStatus.events_emitted} · Mode: Synthetic Demo</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => controlSim('start')} disabled={simStatus.state === 'running'} className="soc-btn-primary">
            <Play className="h-4 w-4" /> Start
          </button>
          <button onClick={() => controlSim('pause')} disabled={simStatus.state !== 'running'} className="soc-btn-secondary">
            <Pause className="h-4 w-4" /> Pause
          </button>
          <button onClick={() => controlSim('stop')} disabled={simStatus.state === 'stopped'} className="soc-btn-secondary">
            <Square className="h-4 w-4" /> Stop
          </button>
          <button onClick={() => controlSim('step')} className="soc-btn-secondary">
            <StepForward className="h-4 w-4" /> Emit Single Event
          </button>
        </div>
      </div>

      <div className="soc-card p-5">
        <h2 className="text-sm font-semibold mb-4">Real-Time Security Event Stream</h2>
        <div className="space-y-2.5 max-h-[560px] overflow-y-auto pr-1">
          {feed.length === 0 ? (
            <p className="text-sm text-slate-400 py-8 text-center">No events yet. Click Start or Emit Single Event.</p>
          ) : (
            feed.map((ev, idx) => (
              <div key={`${ev.event_id}-${idx}`} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-sky-400">{ev.event_id}</span>
                    <SeverityBadge value={ev.severity} />
                    <span className="text-xs font-medium text-slate-300">{ev.event_category}</span>
                    {ev.is_simulated && (
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">SIMULATED</span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 mt-1 truncate">{ev.description}</p>
                </div>
                <div className="text-right shrink-0">
                  <p className="text-xs font-mono text-slate-300">{ev.source_identifier} → {ev.destination_identifier}</p>
                  <p className="text-[11px] text-slate-500">{new Date(ev.timestamp).toLocaleTimeString()} · Conf {(ev.confidence_score * 100).toFixed(0)}%</p>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
