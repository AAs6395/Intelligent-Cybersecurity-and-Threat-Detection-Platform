import React, { useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

export const IntrusionDetectionPage: React.FC = () => {
  const [form, setForm] = useState({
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
  });
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const r = await api.post('/ml/intrusion-detection', form);
      setResult(r.data);
    } finally {
      setLoading(false);
    }
  };

  const probData = result
    ? Object.entries(result.class_probabilities).map(([name, prob]) => ({
        name: name.replace(' indicators', ''),
        probability: Number(((prob as number) * 100).toFixed(1)),
      }))
    : [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><ShieldAlert className="h-6 w-6 text-orange-400" /> Network Intrusion Classification</h1>
        <p className="text-xs text-slate-400 mt-0.5">Supervised multi-class classifier with SHAP feature attribution</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form onSubmit={submit} className="lg:col-span-5 soc-card p-5 space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="text-xs text-slate-400">Protocol</label>
              <select className="soc-input" value={form.protocol_type} onChange={(e) => setForm({ ...form, protocol_type: e.target.value })}>
                {['TCP', 'UDP', 'HTTP', 'HTTPS', 'SSH', 'DNS', 'ICMP'].map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
            </div>
            <div>
              <label className="text-xs text-slate-400">Asset Criticality</label>
              <select className="soc-input" value={form.asset_criticality} onChange={(e) => setForm({ ...form, asset_criticality: e.target.value })}>
                {['Low', 'Medium', 'High', 'Critical'].map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
            {[
              ['duration', 'Duration (s)'],
              ['dst_port', 'Destination Port'],
              ['packet_count', 'Packet Count'],
              ['packet_size', 'Packet Size'],
              ['bytes_transferred', 'Bytes Transferred'],
              ['connection_frequency', 'Conn Frequency'],
              ['failed_connection_count', 'Failed Connections'],
              ['traffic_rate', 'Traffic Rate'],
            ].map(([k, lbl]) => (
              <div key={k}>
                <label className="text-xs text-slate-400">{lbl}</label>
                <input type="number" step="any" className="soc-input" value={(form as any)[k]} onChange={(e) => setForm({ ...form, [k]: Number(e.target.value) })} />
              </div>
            ))}
          </div>
          <button type="submit" disabled={loading} className="soc-btn-primary w-full">
            {loading ? 'Classifying...' : 'Classify Network Traffic'}
          </button>
        </form>

        <div className="lg:col-span-7 soc-card p-5 space-y-5">
          {!result ? (
            <p className="text-sm text-slate-400 py-12 text-center">Run classification to inspect predicted category, class probabilities, and SHAP values.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-lg bg-slate-950/60 border border-slate-800">
                <div>
                  <p className="text-xs text-slate-400">Predicted Category ({result.model_name})</p>
                  <p className="text-xl font-bold text-white mt-0.5">{result.predicted_category}</p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-slate-400">Confidence</p>
                  <p className="text-2xl font-mono font-bold text-sky-400">{(result.confidence * 100).toFixed(1)}%</p>
                </div>
                <SeverityBadge value={result.severity_assessment.severity} />
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">Class Probability Distribution (%)</h3>
                <div className="h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={probData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                      <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                      <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                      <Bar dataKey="probability" fill="#0ea5e9" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">SHAP Top Contributing Features</h3>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {result.top_contributing_features.map((f: any) => (
                    <div key={f.feature} className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
                      <p className="text-xs text-slate-400 truncate">{f.feature}</p>
                      <p className="text-sm font-mono font-semibold text-cyan-400">{f.shap_value}</p>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
