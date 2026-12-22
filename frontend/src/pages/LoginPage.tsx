import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Lock, Shield } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [ident, setIdent] = useState('analyst@cybershield.local');
  const [password, setPassword] = useState('Analyst@2026!');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(ident, password);
      navigate('/dashboard');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = (email: string, pw: string) => {
    setIdent(email);
    setPassword(pw);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#060a13] px-4">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-[#0d1424] p-7 shadow-xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="h-10 w-10 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">CyberShield AI Sign In</h1>
            <p className="text-xs text-slate-400">Authorized SOC Personnel Only</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-400">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Email or Username</label>
            <input
              type="text"
              value={ident}
              onChange={(e) => setIdent(e.target.value)}
              className="soc-input"
              required
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="soc-input"
              required
            />
          </div>
          <button type="submit" disabled={submitting} className="soc-btn-primary w-full py-2.5">
            <Lock className="h-4 w-4" />
            {submitting ? 'Authenticating...' : 'Sign In to SOC'}
          </button>
        </form>

        <div className="mt-5 pt-4 border-t border-slate-800">
          <p className="text-[11px] uppercase tracking-wider text-slate-500 mb-2">Demo RBAC Quick-Fill (Local Dev)</p>
          <div className="grid grid-cols-3 gap-2">
            <button type="button" onClick={() => fillDemo('analyst@cybershield.local', 'Analyst@2026!')} className="soc-btn-secondary text-xs py-1.5">
              Analyst
            </button>
            <button type="button" onClick={() => fillDemo('admin@cybershield.local', 'Admin@2026!')} className="soc-btn-secondary text-xs py-1.5">
              Admin
            </button>
            <button type="button" onClick={() => fillDemo('manager@cybershield.local', 'Manager@2026!')} className="soc-btn-secondary text-xs py-1.5">
              Manager
            </button>
          </div>
        </div>

        <p className="mt-5 text-center text-xs text-slate-400">
          Need an account?{' '}
          <Link to="/register" className="text-sky-400 hover:underline">Register here</Link>
        </p>
      </div>
    </div>
  );
};
