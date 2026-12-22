import React, { useState } from 'react';
import { Network, Play } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

const PRESETS = {
  normal: {
    source_ip: '10.20.8.41', destination_ip: '10.20.1.10', duration: 3.5, protocol_type: 'HTTPS',
    src_port: 52100, dst_port: 443, packet_count: 22, packet_size: 650, bytes_transferred: 14300,
    connection_frequency: 4.5, failed_connection_count: 0, traffic_rate: 4085, asset_criticality: 'Medium',
  },
  dos: {
    source_ip: '198.51.100.77', destination_ip: '10.20.1.10', duration: 0.4, protocol_type: 'TCP',
    src_port: 44120, dst_port: 80, packet_count: 2100, packet_size: 90, bytes_transferred: 189000,
    connection_frequency: 165, failed_connection_count: 22, traffic_rate: 472500, asset_criticality: 'Critical',
  },
  scan: {
    source_ip: '192.0.2.118', destination_ip: '10.20.2.15', duration: 0.08, protocol_type: 'TCP',
    src_port: 60120, dst_port: 3306, packet_count: 3, packet_size: 60, bytes_transferred: 180,
    connection_frequency: 95, failed_connection_count: 41, traffic_rate: 2250, asset_criticality: 'High',
  },
};

export const NetworkAnomalyPage: React.FC = () => {
  const [form, setForm] = useState<any>({ ...PRESETS.dos, model_choice: 'best' });
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const runDetection = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await api.post('/ml/network-anomaly', form);
      setResult(res.data);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><Network className="h-6 w-6 text-sky-400" /> Network Anomaly Detection</h1>
          <p className="text-xs text-slate-400 mt-0.5">Compare Isolation Forest, LOF, One-Class SVM, and PyTorch Autoencoder</p>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={() => setForm({ ...PRESETS.normal, model_choice: form.model_choice })} className="soc-btn-secondary text-xs">Preset: Normal</button>
          <button type="button" onClick={() => setForm({ ...PRESETS.dos, model_choice: form.model_choice })} className="soc-btn-secondary text-xs">Preset: DoS Spike</button>
          <button type="button" onClick={() => setForm({ ...PRESETS.scan, model_choice: form.model_choice })} className="soc-btn-secondary text-xs">Preset: Port Scan</button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form onSubmit={runDetection} className="lg:col-span-5 soc-card p-5 space-y-3">
          <h2 className="text-sm font-semibold mb-2">Flow Telemetry Features</h2>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="text-xs text-slate-400">Algorithm</label>
              <select className="soc-input" value={form.model_choice} onChange={(e) => setForm({ ...form, model_choice: e.target.value })}>
                <option value="best">Best Selected Model</option>
                <option value="autoencoder">PyTorch Autoencoder</option>
                <option value="isolation_forest">Isolation Forest</option>
                <option value="lof">Local Outlier Factor</option>
                <option value="ocsvm">One-Class SVM</option>
              </select>
            </div>
            <div>
              <label className="text-xs text-slate-400">Protocol</label>
              <select className="soc-input" value={form.protocol_type} onChange={(e) => setForm({ ...form, protocol_type: e.target.value })}>
                {['TCP', 'UDP', 'HTTP', 'HTTPS', 'SSH', 'DNS', 'ICMP'].map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
            </div>
            {[
              ['duration', 'Duration (s)'],
              ['packet_count', 'Packet Count'],
              ['packet_size', 'Packet Size (B)'],
              ['bytes_transferred', 'Bytes Transferred'],
              ['connection_frequency', 'Conn Frequency (/m)'],
              ['failed_connection_count', 'Failed Connections'],
              ['traffic_rate', 'Traffic Rate (B/s)'],
              ['dst_port', 'Destination Port'],
            ].map(([key, label]) => (
              <div key={key}>
                <label className="text-xs text-slate-400">{label}</label>
                <input
                  type="number"
                  step="any"
                  className="soc-input"
                  value={form[key]}
                  onChange={(e) => setForm({ ...form, [key]: Number(e.target.value) })}
                />
              </div>
            ))}
          </div>
          <button type="submit" disabled={loading} className="soc-btn-primary w-full mt-2">
            <Play className="h-4 w-4" /> {loading ? 'Scoring Flow...' : 'Analyze Network Flow'}
          </button>
        </form>

        <div className="lg:col-span-7 soc-card p-5">
          <h2 className="text-sm font-semibold mb-4">Explainable Anomaly Analysis</h2>
          {!result ? (
            <p className="text-sm text-slate-400 py-12 text-center">Submit network telemetry parameters to view anomaly scores and feature contributions.</p>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-lg bg-slate-950/60 border border-slate-800">
                <div>
                  <p className="text-xs text-slate-400">Detection Verdict ({result.detection_method})</p>
                  <p className={`text-xl font-bold mt-0.5 ${result.is_anomaly ? 'text-red-400' : 'text-emerald-400'}`}>
                    {result.is_anomaly ? 'Anomaly Flagged' : 'Normal Baseline'}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-slate-400">Anomaly Score</p>
                  <p className="text-2xl font-mono font-bold text-sky-400">{(result.anomaly_score * 100).toFixed(1)}%</p>
                </div>
                <SeverityBadge value={result.severity_assessment.severity} />
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">Explanation Reasons</h3>
                <ul className="list-disc pl-5 space-y-1 text-sm text-slate-300">
                  {result.reasons.map((r: string, idx: number) => <li key={idx}>{r}</li>)}
                </ul>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">Top Contributing Features</h3>
                <div className="h-48">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={result.top_contributing_features} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                      <YAxis dataKey="feature" type="category" stroke="#94a3b8" fontSize={11} width={135} />
                      <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                      <Bar dataKey="impact" fill="#22d3ee" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <p className="text-xs text-slate-400 border-t border-slate-800 pt-3">{result.distinction_note}</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
