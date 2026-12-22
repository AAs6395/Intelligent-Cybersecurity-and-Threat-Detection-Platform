import React, { useEffect, useState } from 'react';
import { FileSearch, Search, Upload } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

export const LogAnalysisPage: React.FC = () => {
  const [events, setEvents] = useState<any[]>([]);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('server');
  const [file, setFile] = useState<File | null>(null);
  const [uploadSummary, setUploadSummary] = useState<any>(null);
  const [error, setError] = useState('');

  const loadEvents = async () => {
    const params: any = { page_size: 40 };
    if (search) params.search = search;
    if (severity) params.severity = severity;
    const res = await api.get('/events', { params });
    setEvents(res.data.items || []);
  };

  useEffect(() => {
    loadEvents().catch(() => {});
  }, [severity]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setError('');
    const fd = new FormData();
    fd.append('file', file);
    fd.append('event_source', source);
    try {
      const res = await api.post('/events/upload', fd, { headers: { 'Content-Type': 'multipart/form-data' } });
      setUploadSummary(res.data);
      await loadEvents();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Upload failed');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><FileSearch className="h-6 w-6 text-sky-400" /> Security Log Analysis Engine</h1>
        <p className="text-xs text-slate-400 mt-0.5">Upload JSON, CSV, or plain-text logs with automatic redaction, normalization, and correlation</p>
      </div>

      <form onSubmit={handleUpload} className="soc-card p-5 flex flex-wrap items-end gap-4">
        <div className="flex-1 min-w-[220px]">
          <label className="block text-xs text-slate-400 mb-1">Log File (.json, .csv, .txt, .log)</label>
          <input type="file" accept=".json,.csv,.txt,.log" onChange={(e) => setFile(e.target.files?.[0] || null)} className="soc-input" required />
        </div>
        <div className="w-44">
          <label className="block text-xs text-slate-400 mb-1">Default Source</label>
          <select className="soc-input" value={source} onChange={(e) => setSource(e.target.value)}>
            {['authentication', 'application', 'firewall', 'server', 'network', 'cloud'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
        <button type="submit" className="soc-btn-primary">
          <Upload className="h-4 w-4" /> Ingest &amp; Correlate
        </button>
      </form>

      {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-400">{error}</div>}
      {uploadSummary && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
          Parsed {uploadSummary.parsed_count} entries · Inserted {uploadSummary.inserted_count} · Skipped {uploadSummary.duplicates_skipped} duplicates · Alerts created: {uploadSummary.alerts_created} · Incidents correlated: {uploadSummary.incidents_created}
        </div>
      )}

      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap gap-3">
          <div className="flex-1 min-w-[200px] flex gap-2">
            <input
              placeholder="Search source IP, category, description..."
              className="soc-input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button onClick={() => loadEvents()} className="soc-btn-secondary"><Search className="h-4 w-4" /></button>
          </div>
          <select className="soc-input w-44" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Event ID</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Src → Dst</th>
                <th className="py-2">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2.5 pr-3 font-mono text-sky-400">{ev.event_id}</td>
                  <td className="py-2.5 pr-3 uppercase">{ev.event_source}</td>
                  <td className="py-2.5 pr-3">{ev.event_category}</td>
                  <td className="py-2.5 pr-3"><SeverityBadge value={ev.severity} /></td>
                  <td className="py-2.5 pr-3 font-mono">{ev.source_identifier} → {ev.destination_identifier}</td>
                  <td className="py-2.5 max-w-md truncate text-slate-300">{ev.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
