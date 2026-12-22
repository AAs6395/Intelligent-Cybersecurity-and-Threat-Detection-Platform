import React, { useState } from 'react';
import { KeyRound } from 'lucide-react';
import { api } from '../services/api';

export const LoginDetectionPage: React.FC = () => {
  const [form, setForm] = useState({
    username_target: 'jdoe',
    source_ip: '203.0.113.88',
    failed_attempts_10m: 14,
    login_hour: 2,
    is_new_device: true,
    geo_distance_km: 4200,
    session_duration_min: 1.5,
    login_frequency_24h: 26,
    is_vpn_known: false,
  });
  const [result, setResult] = useState<any>(null);

  const analyze = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await api.post('/ml/login-anomaly', form);
    setResult(res.data);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><KeyRound className="h-6 w-6 text-cyan-400" /> Suspicious Login Detection</h1>
        <p className="text-xs text-slate-400 mt-0.5">Multi-factor behavioral anomaly detection with single-event false-positive guardrails</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form onSubmit={analyze} className="lg:col-span-5 soc-card p-5 space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="text-xs text-slate-400">Target Username</label>
              <input className="soc-input" value={form.username_target} onChange={(e) => setForm({ ...form, username_target: e.target.value })} />
            </div>
            <div>
              <label className="text-xs text-slate-400">Source IP</label>
              <input className="soc-input" value={form.source_ip} onChange={(e) => setForm({ ...form, source_ip: e.target.value })} />
            </div>
            <div>
              <label className="text-xs text-slate-400">Failed Attempts (10m)</label>
              <input type="number" className="soc-input" value={form.failed_attempts_10m} onChange={(e) => setForm({ ...form, failed_attempts_10m: Number(e.target.value) })} />
            </div>
            <div>
              <label className="text-xs text-slate-400">Login Hour (0-23 UTC)</label>
              <input type="number" min={0} max={23} className="soc-input" value={form.login_hour} onChange={(e) => setForm({ ...form, login_hour: Number(e.target.value) })} />
            </div>
            <div>
              <label className="text-xs text-slate-400">Geo Distance (km)</label>
              <input type="number" className="soc-input" value={form.geo_distance_km} onChange={(e) => setForm({ ...form, geo_distance_km: Number(e.target.value) })} />
            </div>
            <div>
              <label className="text-xs text-slate-400">Session Duration (min)</label>
              <input type="number" step="0.1" className="soc-input" value={form.session_duration_min} onChange={(e) => setForm({ ...form, session_duration_min: Number(e.target.value) })} />
            </div>
            <div>
              <label className="text-xs text-slate-400">24h Login Frequency</label>
              <input type="number" className="soc-input" value={form.login_frequency_24h} onChange={(e) => setForm({ ...form, login_frequency_24h: Number(e.target.value) })} />
            </div>
          </div>
          <div className="flex gap-4 pt-1">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={form.is_new_device} onChange={(e) => setForm({ ...form, is_new_device: e.target.checked })} />
              New Device
            </label>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={form.is_vpn_known} onChange={(e) => setForm({ ...form, is_vpn_known: e.target.checked })} />
              Known Corporate VPN
            </label>
          </div>
          <button type="submit" className="soc-btn-primary w-full">Evaluate Login Event</button>
        </form>

        <div className="lg:col-span-7 soc-card p-5">
          {!result ? (
            <p className="text-sm text-slate-400 py-12 text-center">Submit authentication telemetry to evaluate risk verdict.</p>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center justify-between p-4 rounded-lg border border-slate-800 bg-slate-950/60">
                <div>
                  <p className="text-xs text-slate-400">Risk Verdict ({result.independent_signals_triggered} independent signals)</p>
                  <p className={`text-xl font-bold mt-0.5 ${result.risk_verdict === 'High-Risk Anomaly' ? 'text-red-400' : result.risk_verdict === 'Needs Review' ? 'text-amber-400' : 'text-emerald-400'}`}>
                    {result.risk_verdict}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-slate-400">Anomaly Score</p>
                  <p className="text-2xl font-mono font-bold text-sky-400">{(result.anomaly_score * 100).toFixed(1)}%</p>
                </div>
              </div>
              <ul className="list-disc pl-5 space-y-1.5 text-sm text-slate-300">
                {result.reasons.map((r: string, i: number) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
