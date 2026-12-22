import React, { useEffect, useState } from 'react';
import { Users } from 'lucide-react';
import { api } from '../services/api';

export const UsersPage: React.FC = () => {
  const [users, setUsers] = useState<any[]>([]);
  const [error, setError] = useState('');

  const load = async () => {
    try {
      const r = await api.get('/admin/users');
      setUsers(r.data.items || []);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Administrator access required');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const changeRole = async (id: string, role_name: string, is_active: boolean) => {
    await api.patch(`/admin/users/${id}`, { role_name, is_active });
    await load();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Users className="h-6 w-6 text-sky-400" /> User &amp; Role Management</h1>
        <p className="text-xs text-slate-400 mt-0.5">Manage SOC user roles and account status</p>
      </div>

      {error ? (
        <div className="soc-card p-6 text-red-400">{error}</div>
      ) : (
        <div className="soc-card p-5 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Username</th>
                <th className="py-2 pr-4">Email</th>
                <th className="py-2 pr-4">Role</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-3 pr-4 font-medium">{u.full_name}</td>
                  <td className="py-3 pr-4 font-mono text-xs text-sky-400">{u.username}</td>
                  <td className="py-3 pr-4 text-xs text-slate-400">{u.email}</td>
                  <td className="py-3 pr-4">
                    <select
                      className="soc-input w-48 py-1 text-xs"
                      value={u.role}
                      onChange={(e) => changeRole(u.id, e.target.value, u.is_active)}
                    >
                      <option value="Security Analyst">Security Analyst</option>
                      <option value="Security Administrator">Security Administrator</option>
                      <option value="Security Manager">Security Manager</option>
                    </select>
                  </td>
                  <td className="py-3">
                    <button
                      onClick={() => changeRole(u.id, u.role, !u.is_active)}
                      className={`rounded-full px-2.5 py-0.5 text-xs border ${u.is_active ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400' : 'border-red-500/30 bg-red-500/10 text-red-400'}`}
                    >
                      {u.is_active ? 'Active' : 'Disabled'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
