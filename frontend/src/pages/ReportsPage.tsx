import React, { useEffect, useState } from 'react';
import { Download, FileText, Plus } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';

export const ReportsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [reports, setReports] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [reportType, setReportType] = useState<'incident' | 'periodic_summary'>('periodic_summary');
  const [incidentId, setIncidentId] = useState('');

  const load = async () => {
    const [r, i] = await Promise.all([api.get('/reports'), api.get('/incidents')]);
    setReports(r.data.items || []);
    const incs = i.data.items || [];
    setIncidents(incs);
    if (incs.length > 0 && !incidentId) setIncidentId(incs[0].id);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const generate = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.post('/reports/generate', {
      report_type: reportType,
      incident_id: reportType === 'incident' ? incidentId : null,
    });
    await load();
  };

  const downloadFile = async (id: string, fmt: string, ext: string) => {
    const res = await api.get(`/reports/${id}/download?fmt=${fmt}`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershield_report_${id.slice(0, 8)}.${ext}`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><FileText className="h-6 w-6 text-sky-400" /> Security Reports</h1>
        <p className="text-xs text-slate-400 mt-0.5">Generate &amp; export structured incident and periodic SOC reports (PDF, Markdown, JSON, CSV)</p>
      </div>

      {hasPermission('reports:generate') && (
        <form onSubmit={generate} className="soc-card p-5 flex flex-wrap items-end gap-4">
          <div className="w-52">
            <label className="text-xs text-slate-400">Report Type</label>
            <select className="soc-input mt-1" value={reportType} onChange={(e) => setReportType(e.target.value as any)}>
              <option value="periodic_summary">Periodic Summary Report</option>
              <option value="incident">Individual Incident Report</option>
            </select>
          </div>
          {reportType === 'incident' && (
            <div className="flex-1 min-w-[220px]">
              <label className="text-xs text-slate-400">Select Incident</label>
              <select className="soc-input mt-1" value={incidentId} onChange={(e) => setIncidentId(e.target.value)}>
                {incidents.map((inc) => (
                  <option key={inc.id} value={inc.id}>{inc.incident_code} — {inc.title}</option>
                ))}
              </select>
            </div>
          )}
          <button type="submit" className="soc-btn-primary"><Plus className="h-4 w-4" /> Generate Report</button>
        </form>
      )}

      <div className="soc-card p-5 space-y-3">
        <h2 className="text-sm font-semibold">Generated Reports</h2>
        {reports.length === 0 ? (
          <p className="text-sm text-slate-400 py-8 text-center">No reports generated yet.</p>
        ) : (
          <div className="space-y-2.5">
            {reports.map((rep) => (
              <div key={rep.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="text-sm font-semibold text-white">{rep.title}</p>
                  <p className="text-xs text-slate-400">{rep.report_type} · {new Date(rep.created_at).toLocaleString()}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {[
                    ['pdf', 'pdf', 'PDF'],
                    ['markdown', 'md', 'Markdown'],
                    ['json', 'json', 'JSON'],
                    ['csv', 'csv', 'Events CSV'],
                  ].map(([fmt, ext, lbl]) => (
                    <button key={fmt} onClick={() => downloadFile(rep.id, fmt, ext)} className="soc-btn-secondary text-xs">
                      <Download className="h-3.5 w-3.5" /> {lbl}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
