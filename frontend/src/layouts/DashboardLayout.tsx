import React, { useState } from 'react';
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  BookOpen,
  Bot,
  Cpu,
  FileSearch,
  FileText,
  KeyRound,
  LayoutDashboard,
  LogOut,
  MailWarning,
  Menu,
  Moon,
  Network,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Users,
  Workflow,
  X,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

const NAV_GROUPS = [
  {
    label: 'SOC Operations',
    items: [
      { to: '/dashboard', label: 'Security Overview', icon: LayoutDashboard },
      { to: '/monitoring', label: 'Live Monitoring', icon: Activity },
      { to: '/incidents', label: 'Incidents', icon: AlertTriangle },
      { to: '/logs', label: 'Log Analysis', icon: FileSearch },
    ],
  },
  {
    label: 'ML & Threat Detection',
    items: [
      { to: '/network-anomaly', label: 'Network Anomaly', icon: Network },
      { to: '/intrusion-detection', label: 'Intrusion Classifier', icon: ShieldAlert },
      { to: '/phishing-detection', label: 'Phishing Detection', icon: MailWarning },
      { to: '/login-detection', label: 'Suspicious Logins', icon: KeyRound },
    ],
  },
  {
    label: 'AI, RAG & Analytics',
    items: [
      { to: '/assistant', label: 'AI Security Assistant', icon: Bot },
      { to: '/knowledge-base', label: 'Knowledge Base', icon: BookOpen },
      { to: '/agents', label: 'Agent Workflow', icon: Workflow },
      { to: '/threat-analytics', label: 'Threat Analytics', icon: BarChart3 },
      { to: '/model-performance', label: 'ML Model Metrics', icon: Cpu },
      { to: '/reports', label: 'Security Reports', icon: FileText },
    ],
  },
  {
    label: 'Governance & Admin',
    items: [
      { to: '/users', label: 'User Management', icon: Users, perm: 'users:manage' },
      { to: '/audit-logs', label: 'Audit Logs', icon: ScrollText, perm: 'audit:read' },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

export const DashboardLayout: React.FC = () => {
  const { user, logout, hasPermission } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(() => document.documentElement.classList.contains('dark'));

  const toggleTheme = () => {
    const next = !darkMode;
    setDarkMode(next);
    document.documentElement.classList.toggle('dark', next);
  };

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#070b14] text-slate-900 dark:text-slate-100">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 transform border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between px-4 border-b border-slate-200 dark:border-slate-800">
          <Link to="/dashboard" className="flex items-center gap-2.5 font-semibold tracking-tight">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-600/20 text-sky-500 border border-sky-500/30">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <span className="text-sm font-bold text-slate-900 dark:text-white">CyberShield AI</span>
              <span className="block text-[10px] font-medium uppercase tracking-wider text-sky-500">Enterprise SOC</span>
            </div>
          </Link>
          <button onClick={() => setSidebarOpen(false)} className="lg:hidden p-1 text-slate-400 hover:text-slate-200">
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="h-[calc(100vh-4rem)] overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => {
            const visibleItems = group.items.filter((i) => !i.perm || hasPermission(i.perm));
            if (visibleItems.length === 0) return null;
            return (
              <div key={group.label}>
                <p className="px-2 mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                  {group.label}
                </p>
                <div className="space-y-0.5">
                  {visibleItems.map((item) => {
                    const Icon = item.icon;
                    const active = location.pathname === item.to || location.pathname.startsWith(`${item.to}/`);
                    return (
                      <Link
                        key={item.to}
                        to={item.to}
                        onClick={() => setSidebarOpen(false)}
                        className={`flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors ${
                          active
                            ? 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border border-sky-500/20'
                            : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                        }`}
                      >
                        <Icon className="h-4 w-4 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </Link>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-16 flex items-center justify-between px-4 sm:px-6 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-[#0b1120]/90 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-500"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-block h-2 w-2 rounded-full bg-emerald-500" />
              <span>Authorized Defensive Monitoring Mode</span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={toggleTheme}
              aria-label="Toggle theme"
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {user && (
              <div className="flex items-center gap-3 pl-2 border-l border-slate-200 dark:border-slate-800">
                <div className="text-right hidden sm:block">
                  <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">{user.full_name}</p>
                  <p className="text-[11px] text-sky-600 dark:text-sky-400">{user.role}</p>
                </div>
                <button
                  onClick={handleLogout}
                  title="Sign out"
                  className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-red-500 hover:border-red-500/30"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 overflow-x-hidden">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
