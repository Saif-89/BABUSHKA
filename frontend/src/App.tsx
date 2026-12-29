import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ShieldAlert } from 'lucide-react';
import { AuthProvider, useAuth } from './state/AuthContext';
import { ToastProvider } from './state/ToastContext';
import { Layout } from './components/Layout';
import { LoginPage } from './pages/Login';
import { DashboardPage } from './pages/Dashboard';
import { AlertsPage, AlertDetailPage } from './pages/Alerts';
import { IncidentsPage, IncidentDetailPage } from './pages/Incidents';
import { AssetsPage, AssetDetailPage } from './pages/Assets';
import { FindingsPage, FindingDetailPage } from './pages/Findings';
import { DecisionsPage, DecisionDetailPage } from './pages/Decisions';
import { EdrPage } from './pages/Edr';
import { VulnerabilitiesPage } from './pages/Vulnerabilities';
import { CompliancePage } from './pages/Compliance';
import { AssessmentsPage } from './pages/Assessments';
import { HuntingPage } from './pages/Hunting';
import { IntelPage } from './pages/Intel';
import { AiPage } from './pages/Ai';
import { RemediationPage, RemediationDetailPage } from './pages/Remediation';
import { IntegrationsPage } from './pages/Integrations';
import { WorkflowsPage } from './pages/Workflows';
import { AuditPage } from './pages/Audit';
import { SettingsPage } from './pages/Settings';
import { UsersPage } from './pages/Users';
import { Card } from './components/ui';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      staleTime: 10_000,
    },
  },
});

function Splash() {
  return (
    <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center' }}>
      <div className="row" style={{ gap: 12, color: 'var(--text-muted)' }}>
        <span className="spinner" />
        Loading Babushka…
      </div>
    </div>
  );
}

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) return <Splash />;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return <Layout>{children}</Layout>;
}

function RequirePermission({ permission, children }: { permission: string; children: ReactNode }) {
  const { can } = useAuth();
  if (!can(permission)) {
    return (
      <Card>
        <div className="empty">
          <div className="empty-icon" style={{ color: 'var(--high)' }}>
            <ShieldAlert size={20} />
          </div>
          <div className="empty-title">Insufficient permission</div>
          <div className="empty-desc">Your role does not include <code>{permission}</code>. Contact an administrator if you need access.</div>
        </div>
      </Card>
    );
  }
  return <>{children}</>;
}

function NotFound() {
  return (
    <Card>
      <div className="empty">
        <div className="empty-title">Page not found</div>
        <div className="empty-desc">The requested view does not exist in this Babushka build.</div>
      </div>
    </Card>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider>
          <ToastProvider>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route
                path="/*"
                element={
                  <RequireAuth>
                    <Routes>
                      <Route index element={<DashboardPage />} />
                      <Route path="alerts" element={<RequirePermission permission="alerts:read"><AlertsPage /></RequirePermission>} />
                      <Route path="alerts/:id" element={<RequirePermission permission="alerts:read"><AlertDetailPage /></RequirePermission>} />
                      <Route path="incidents" element={<RequirePermission permission="incidents:read"><IncidentsPage /></RequirePermission>} />
                      <Route path="incidents/:id" element={<RequirePermission permission="incidents:read"><IncidentDetailPage /></RequirePermission>} />
                      <Route path="assets" element={<RequirePermission permission="assets:read"><AssetsPage /></RequirePermission>} />
                      <Route path="assets/:id" element={<RequirePermission permission="assets:read"><AssetDetailPage /></RequirePermission>} />
                      <Route path="findings" element={<RequirePermission permission="findings:read"><FindingsPage /></RequirePermission>} />
                      <Route path="findings/:id" element={<RequirePermission permission="findings:read"><FindingDetailPage /></RequirePermission>} />
                      <Route path="decisions" element={<RequirePermission permission="decisions:read"><DecisionsPage /></RequirePermission>} />
                      <Route path="decisions/:decisionId" element={<RequirePermission permission="decisions:read"><DecisionDetailPage /></RequirePermission>} />
                      <Route path="edr" element={<RequirePermission permission="dfir:read"><EdrPage /></RequirePermission>} />
                      <Route path="vulnerabilities" element={<RequirePermission permission="findings:read"><VulnerabilitiesPage /></RequirePermission>} />
                      <Route path="compliance" element={<RequirePermission permission="findings:read"><CompliancePage /></RequirePermission>} />
                      <Route path="assessments" element={<RequirePermission permission="assessments:read"><AssessmentsPage /></RequirePermission>} />
                      <Route path="hunting" element={<RequirePermission permission="hunting:read"><HuntingPage /></RequirePermission>} />
                      <Route path="intel" element={<RequirePermission permission="intel:read"><IntelPage /></RequirePermission>} />
                      <Route path="ai" element={<RequirePermission permission="ai:read"><AiPage /></RequirePermission>} />
                      <Route path="remediation" element={<RequirePermission permission="remediation:read"><RemediationPage /></RequirePermission>} />
                      <Route path="remediation/:proposalId" element={<RequirePermission permission="remediation:read"><RemediationDetailPage /></RequirePermission>} />
                      <Route path="integrations" element={<RequirePermission permission="integrations:read"><IntegrationsPage /></RequirePermission>} />
                      <Route path="workflows" element={<RequirePermission permission="alerts:read"><WorkflowsPage /></RequirePermission>} />
                      <Route path="audit" element={<RequirePermission permission="audit:read"><AuditPage /></RequirePermission>} />
                      <Route path="users" element={<RequirePermission permission="users:manage"><UsersPage /></RequirePermission>} />
                      <Route path="settings" element={<RequirePermission permission="settings:read"><SettingsPage /></RequirePermission>} />
                      <Route path="*" element={<NotFound />} />
                    </Routes>
                  </RequireAuth>
                }
              />
            </Routes>
          </ToastProvider>
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
