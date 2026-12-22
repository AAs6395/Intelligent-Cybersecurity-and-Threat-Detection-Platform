import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { DashboardLayout } from './layouts/DashboardLayout';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { OverviewDashboardPage } from './pages/OverviewDashboardPage';
import { LiveMonitoringPage } from './pages/LiveMonitoringPage';
import { NetworkAnomalyPage } from './pages/NetworkAnomalyPage';
import { IntrusionDetectionPage } from './pages/IntrusionDetectionPage';
import { PhishingDetectionPage } from './pages/PhishingDetectionPage';
import { LoginDetectionPage } from './pages/LoginDetectionPage';
import { LogAnalysisPage } from './pages/LogAnalysisPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IncidentDetailPage } from './pages/IncidentDetailPage';
import { AssistantPage } from './pages/AssistantPage';
import { KnowledgeBasePage } from './pages/KnowledgeBasePage';
import { AgentsPage } from './pages/AgentsPage';
import { ThreatAnalyticsPage } from './pages/ThreatAnalyticsPage';
import { ModelPerformancePage } from './pages/ModelPerformancePage';
import { ReportsPage } from './pages/ReportsPage';
import { UsersPage } from './pages/UsersPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { SettingsPage } from './pages/SettingsPage';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) return <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400">Loading CyberShield AI...</div>;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route
            element={
              <ProtectedRoute>
                <DashboardLayout />
              </ProtectedRoute>
            }
          >
            <Route path="/dashboard" element={<OverviewDashboardPage />} />
            <Route path="/monitoring" element={<LiveMonitoringPage />} />
            <Route path="/network-anomaly" element={<NetworkAnomalyPage />} />
            <Route path="/intrusion-detection" element={<IntrusionDetectionPage />} />
            <Route path="/phishing-detection" element={<PhishingDetectionPage />} />
            <Route path="/login-detection" element={<LoginDetectionPage />} />
            <Route path="/logs" element={<LogAnalysisPage />} />
            <Route path="/incidents" element={<IncidentsPage />} />
            <Route path="/incidents/:id" element={<IncidentDetailPage />} />
            <Route path="/assistant" element={<AssistantPage />} />
            <Route path="/knowledge-base" element={<KnowledgeBasePage />} />
            <Route path="/agents" element={<AgentsPage />} />
            <Route path="/threat-analytics" element={<ThreatAnalyticsPage />} />
            <Route path="/model-performance" element={<ModelPerformancePage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/users" element={<UsersPage />} />
            <Route path="/audit-logs" element={<AuditLogsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
};

export default App;
