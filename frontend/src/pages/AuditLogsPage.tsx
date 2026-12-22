import React, { useEffect, useState } from 'react';
import { ScrollText } from 'lucide-react';
import { api } from '../services/api';

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<any[]>([]);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get('/admin/audit-logs')
      .then((r) => setLogs(r.data.items || []))
      .catch((e) => setError(e.response?.data?.detail || 'Audit log permission required'));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><ScrollText className="h-6 w-6 text-sky-400" /> Audit Logs</h1>
        <p className="text-xs text-slate-400 mt-0.5">Tamper-evident record of authentication, incident updates, approvals, and configuration changes</p>
      </div>

      {error ? (
        <div className="soc-card p-6 text-red-400">{error}</div>
      ) : (
        <div className="soc-card p-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Resource</th>
                <th className="py-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="py-2.5 pr-3 text-slate-400">{new Date(l.created_at).toLocaleString()}</td>
                  <td className="py-2.5 pr-3 font-mono text-sky-400">{l.actor_username}</td>
                  <td className="py-2.5 pr-3">{l.actor_role}</td>
                  <td className="py-2.5 pr-3 font-semibold">{l.action}</td>
                  <td className="py-2.5 pr-3">{l.resource_type}</td>
                  <td className="py-2.5 text-slate-300">{l.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
