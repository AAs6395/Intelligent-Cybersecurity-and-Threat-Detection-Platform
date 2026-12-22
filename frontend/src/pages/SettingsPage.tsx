import React, { useEffect, useState } from 'react';
import { Save, Settings } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';

export const SettingsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [form, setForm] = useState({
    anomaly_threshold: 0.6,
    phishing_threshold: 0.55,
    failed_login_threshold: 5,
    enable_deep_learning: true,
    llm_provider: 'auto',
  });
  const [savedMsg, setSavedMsg] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    api.get('/admin/settings').then((r) => setForm(r.data)).catch(() => {});
  }, []);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedMsg('');
    setError('');
    try {
      const r = await api.put('/admin/settings', form);
      setForm({ ...form, ...r.data });
      setSavedMsg('Detection thresholds updated.');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Permission denied');
    }
  };

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Settings className="h-6 w-6 text-sky-400" /> Platform &amp; Detection Settings</h1>
        <p className="text-xs text-slate-400 mt-0.5">Configure ML alert thresholds and optional Deep Learning / LLM settings</p>
      </div>

      {savedMsg && <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-400">{savedMsg}</div>}
      {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-400">{error}</div>}

      <form onSubmit={save} className="soc-card p-6 space-y-4">
        <div>
          <label className="text-xs text-slate-400">Network Anomaly Score Threshold (0.1 - 0.99)</label>
          <input type="number" step="0.05" min="0.1" max="0.99" className="soc-input mt-1" value={form.anomaly_threshold} onChange={(e) => setForm({ ...form, anomaly_threshold: Number(e.target.value) })} />
        </div>
        <div>
          <label className="text-xs text-slate-400">Phishing Probability Threshold (0.1 - 0.99)</label>
          <input type="number" step="0.05" min="0.1" max="0.99" className="soc-input mt-1" value={form.phishing_threshold} onChange={(e) => setForm({ ...form, phishing_threshold: Number(e.target.value) })} />
        </div>
        <div>
          <label className="text-xs text-slate-400">Failed Login Burst Threshold (10-min window)</label>
          <input type="number" min="1" max="100" className="soc-input mt-1" value={form.failed_login_threshold} onChange={(e) => setForm({ ...form, failed_login_threshold: Number(e.target.value) })} />
        </div>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={form.enable_deep_learning} onChange={(e) => setForm({ ...form, enable_deep_learning: e.target.checked })} />
          Enable PyTorch Deep Learning Autoencoder Inference
        </label>
        {hasPermission('settings:manage') ? (
          <button type="submit" className="soc-btn-primary"><Save className="h-4 w-4" /> Save Configuration</button>
        ) : (
          <p className="text-xs text-amber-400">Read-only view: Security Administrator role required to modify thresholds.</p>
        )}
      </form>
    </div>
  );
};
