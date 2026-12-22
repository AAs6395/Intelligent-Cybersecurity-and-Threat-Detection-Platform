import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  KeyRound,
  MailWarning,
  Network,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { StatCard } from '../components/StatCard';
import { SeverityBadge } from '../components/SeverityBadge';

const SEV_COLORS: Record<string, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#f59e0b',
  Low: '#0ea5e9',
  Informational: '#64748b',
};

export const OverviewDashboardPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get('/analytics/overview')
      .then((r) => setData(r.data))
      .catch((e) => setError(e.response?.data?.detail || 'Failed to load dashboard metrics'))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 animate-pulse">
        {Array.from({ length: 8 }).map((_, i) => (
          <div key={i} className="h-28 rounded-xl bg-slate-800/50" />
        ))}
      </div>
    );
  }

  if (error) {
    return <div className="soc-card p-6 text-red-400">{error}</div>;
  }

  const kpis = data.kpis;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Security Overview Dashboard</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{data.data_label}</p>
        </div>
        <div className="flex gap-2">
          <Link to="/monitoring" className="soc-btn-secondary">Live Stream</Link>
          <Link to="/incidents" className="soc-btn-primary">Manage Incidents</Link>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard title="Total Security Events" value={kpis.total_security_events} icon={Activity} accent="blue" />
        <StatCard title="Active Alerts" value={kpis.active_security_alerts} icon={AlertTriangle} accent="orange" />
        <StatCard title="Critical Incidents" value={kpis.critical_incidents} icon={AlertOctagon} accent="red" />
        <StatCard title="Resolved Incidents" value={kpis.resolved_incidents} icon={CheckCircle2} accent="green" />
        <StatCard title="Suspicious Connections" value={kpis.suspicious_network_connections} icon={Network} accent="cyan" />
        <StatCard title="Potential Phishing" value={kpis.potential_phishing_emails} icon={MailWarning} accent="orange" />
        <StatCard title="Anomalous Logins" value={kpis.failed_or_anomalous_logins} icon={KeyRound} accent="red" />
        <StatCard
          title="Avg Response Time"
          value={`${kpis.avg_response_time_hours}h`}
          subtitle={`False Positive Rate: ${(kpis.false_positive_rate * 100).toFixed(1)}%`}
          icon={Clock}
          accent="blue"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold mb-4">Threat Severity Distribution</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.severity_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f8fafc' }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {data.severity_distribution.map((entry: any) => (
                    <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || '#0ea5e9'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold mb-4">Incident Category Breakdown</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.category_distribution}
                  dataKey="count"
                  nameKey="category"
                  cx="50%"
                  cy="50%"
                  outerRadius={88}
                  label={({ category, count }) => `${category}: ${count}`}
                >
                  {data.category_distribution.map((_: any, idx: number) => (
                    <Cell key={idx} fill={['#0ea5e9', '#ef4444', '#f97316', '#22d3ee', '#10b981'][idx % 5]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f8fafc' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="soc-card p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-sky-400" /> Recent Security Incidents
          </h2>
          <Link to="/incidents" className="text-xs text-sky-400 hover:underline">View all incidents</Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 dark:border-slate-800 text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2.5 pr-4">Code</th>
                <th className="py-2.5 pr-4">Title</th>
                <th className="py-2.5 pr-4">Category</th>
                <th className="py-2.5 pr-4">Severity</th>
                <th className="py-2.5 pr-4">Status</th>
                <th className="py-2.5">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
              {data.recent_incidents.map((inc: any) => (
                <tr key={inc.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 pr-4 font-mono text-xs text-sky-400">
                    <Link to={`/incidents/${inc.id}`} className="hover:underline">{inc.incident_code}</Link>
                  </td>
                  <td className="py-3 pr-4 font-medium">{inc.title}</td>
                  <td className="py-3 pr-4 text-xs text-slate-400">{inc.category}</td>
                  <td className="py-3 pr-4"><SeverityBadge value={inc.severity} /></td>
                  <td className="py-3 pr-4"><SeverityBadge value={inc.status} /></td>
                  <td className="py-3 font-mono text-xs">{(inc.detection_confidence * 100).toFixed(0)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
