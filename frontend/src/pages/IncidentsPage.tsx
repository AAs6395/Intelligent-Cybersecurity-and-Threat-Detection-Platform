import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Plus, Search } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

export const IncidentsPage: React.FC = () => {
  const [incidents, setIncidents] = useState<any[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({
    title: '',
    description: '',
    category: 'Suspicious scanning indicators',
    severity: 'Medium',
    affected_assets: 'web-gw-01',
  });

  const load = async () => {
    const params: any = {};
    if (statusFilter) params.status = statusFilter;
    if (search) params.search = search;
    const res = await api.get('/incidents', { params });
    setIncidents(res.data.items || []);
  };

  useEffect(() => {
    load().catch(() => {});
  }, [statusFilter]);

  const createIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.post('/incidents', {
      ...form,
      affected_assets: form.affected_assets.split(',').map((s) => s.trim()).filter(Boolean),
    });
    setShowCreate(false);
    setForm({ title: '', description: '', category: 'Suspicious scanning indicators', severity: 'Medium', affected_assets: 'web-gw-01' });
    await load();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><AlertTriangle className="h-6 w-6 text-red-400" /> Incident Management</h1>
          <p className="text-xs text-slate-400 mt-0.5">Track detection, investigation, administrator approvals, and resolution</p>
        </div>
        <button onClick={() => setShowCreate((v) => !v)} className="soc-btn-primary">
          <Plus className="h-4 w-4" /> New Incident
        </button>
      </div>

      {showCreate && (
        <form onSubmit={createIncident} className="soc-card p-5 space-y-3">
          <h2 className="text-sm font-semibold">Create Security Incident</h2>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input placeholder="Incident title" className="soc-input sm:col-span-2" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} required />
            <select className="soc-input" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              {['Informational', 'Low', 'Medium', 'High', 'Critical'].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input placeholder="Category" className="soc-input" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} required />
            <input placeholder="Affected assets (comma-separated)" className="soc-input" value={form.affected_assets} onChange={(e) => setForm({ ...form, affected_assets: e.target.value })} />
          </div>
          <textarea rows={3} placeholder="Description & observed evidence..." className="soc-input" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} required />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowCreate(false)} className="soc-btn-secondary">Cancel</button>
            <button type="submit" className="soc-btn-primary">Create Incident</button>
          </div>
        </form>
      )}

      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap gap-3">
          <div className="flex-1 min-w-[200px] flex gap-2">
            <input placeholder="Search incident code, title, category..." className="soc-input" value={search} onChange={(e) => setSearch(e.target.value)} />
            <button onClick={() => load()} className="soc-btn-secondary"><Search className="h-4 w-4" /></button>
          </div>
          <select className="soc-input w-48" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            {['Detected', 'Under investigation', 'Awaiting approval', 'Contained', 'Resolved', 'Closed', 'False positive'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2.5 pr-4">Code</th>
                <th className="py-2.5 pr-4">Title</th>
                <th className="py-2.5 pr-4">Category</th>
                <th className="py-2.5 pr-4">Severity</th>
                <th className="py-2.5 pr-4">Status</th>
                <th className="py-2.5">Detected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {incidents.map((inc) => (
                <tr key={inc.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-4 font-mono text-xs text-sky-400">
                    <Link to={`/incidents/${inc.id}`} className="hover:underline">{inc.incident_code}</Link>
                  </td>
                  <td className="py-3 pr-4 font-medium">
                    <Link to={`/incidents/${inc.id}`} className="hover:text-sky-400">{inc.title}</Link>
                  </td>
                  <td className="py-3 pr-4 text-xs text-slate-400">{inc.category}</td>
                  <td className="py-3 pr-4"><SeverityBadge value={inc.severity} /></td>
                  <td className="py-3 pr-4"><SeverityBadge value={inc.status} /></td>
                  <td className="py-3 text-xs text-slate-400">{new Date(inc.detected_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
