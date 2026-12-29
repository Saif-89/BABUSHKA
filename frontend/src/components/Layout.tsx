import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  Activity,
  BellRing,
  Bug,
  Crosshair,
  GitBranch,
  Gauge,
  LayoutDashboard,
  LogOut,
  Menu,
  MonitorSmartphone,
  Plug,
  Radar,
  ScanLine,
  ListChecks,
  Scale,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  Sparkles,
  Users,
  Wrench,
} from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api';
import { useAuth } from '../state/AuthContext';

interface NavEntry {
  to: string;
  label: string;
  icon: ReactNode;
  permission?: string;
  group: string;
}

const navigation: NavEntry[] = [
  { to: '/', label: 'Overview', icon: <LayoutDashboard size={17} />, group: 'Operations', permission: 'alerts:read' },
  { to: '/alerts', label: 'Alerts', icon: <BellRing size={17} />, group: 'Reactive', permission: 'alerts:read' },
  { to: '/incidents', label: 'Incidents', icon: <ShieldAlert size={17} />, group: 'Reactive', permission: 'incidents:read' },
  { to: '/decisions', label: 'Decision Desk', icon: <Scale size={17} />, group: 'Reactive', permission: 'decisions:read' },
  { to: '/edr', label: 'EDR & DFIR', icon: <MonitorSmartphone size={17} />, group: 'Reactive', permission: 'dfir:read' },
  { to: '/assets', label: 'Assets', icon: <Server size={17} />, group: 'Proactive', permission: 'assets:read' },
  { to: '/findings', label: 'Findings', icon: <Bug size={17} />, group: 'Proactive', permission: 'findings:read' },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: <Gauge size={17} />, group: 'Proactive', permission: 'findings:read' },
  { to: '/compliance', label: 'Compliance', icon: <ListChecks size={17} />, group: 'Proactive', permission: 'findings:read' },
  { to: '/assessments', label: 'Assessments', icon: <ScanLine size={17} />, group: 'Proactive', permission: 'assessments:read' },
  { to: '/hunting', label: 'Threat Hunting', icon: <Crosshair size={17} />, group: 'Proactive', permission: 'hunting:read' },
  { to: '/intel', label: 'Threat Intel', icon: <Radar size={17} />, group: 'Intelligence', permission: 'intel:read' },
  { to: '/ai', label: 'Dolphin AI', icon: <Sparkles size={17} />, group: 'Intelligence', permission: 'ai:read' },
  { to: '/remediation', label: 'Remediation', icon: <Wrench size={17} />, group: 'Remediation', permission: 'remediation:read' },
  { to: '/integrations', label: 'Integrations', icon: <Plug size={17} />, group: 'Platform', permission: 'integrations:read' },
  { to: '/workflows', label: 'Workflows', icon: <GitBranch size={17} />, group: 'Platform', permission: 'alerts:read' },
  { to: '/audit', label: 'Audit Log', icon: <ScrollText size={17} />, group: 'Platform', permission: 'audit:read' },
  { to: '/users', label: 'Users & Access', icon: <Users size={17} />, group: 'Platform', permission: 'users:manage' },
  { to: '/settings', label: 'Settings', icon: <Settings size={17} />, group: 'Platform', permission: 'settings:read' },
];

const groups = ['Operations', 'Reactive', 'Proactive', 'Intelligence', 'Remediation', 'Platform'];

export function Layout({ children }: { children: ReactNode }) {
  const { user, can, logout } = useAuth();
  const location = useLocation();
  const [open, setOpen] = useState(false);

  const health = useQuery({
    queryKey: ['shell-health'],
    queryFn: () => api.get<{ status: string; integrations?: unknown[] }>('/health').catch(() => null),
    refetchInterval: 30_000,
    retry: false,
  });

  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  const status = health.data?.status ?? 'unknown';
  const dotClass = health.isError ? 'bad' : status === 'ok' ? 'ok' : status === 'degraded' ? 'warn' : 'warn';
  const statusLabel = health.isError ? 'API unreachable' : status === 'ok' ? 'All systems operational' : status === 'degraded' ? 'Degraded' : 'Checking...';

  const visible = navigation.filter((entry) => !entry.permission || can(entry.permission));

  return (
    <div className="app-shell">
      {open ? <div className="overlay" onClick={() => setOpen(false)} /> : null}
      <aside className={`sidebar ${open ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark">
            <img src="/logo.png" alt="Babushka emblem" />
          </div>
          <div>
            <div className="brand-name">BABUSHKA</div>
            <div className="brand-sub">Security Operations</div>
          </div>
        </div>

        <nav className="nav" aria-label="Primary">
          {groups.map((group) => {
            const entries = visible.filter((entry) => entry.group === group);
            if (entries.length === 0) return null;
            return (
              <div className="nav-group" key={group}>
                <div className="nav-group-label">{group}</div>
                {entries.map((entry) => (
                  <NavLink
                    key={entry.to}
                    to={entry.to}
                    end={entry.to === '/'}
                    className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
                  >
                    {entry.icon}
                    <span>{entry.label}</span>
                  </NavLink>
                ))}
              </div>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="user-chip">
            <div className="avatar">{(user?.name || user?.email || '?').slice(0, 2).toUpperCase()}</div>
            <div className="user-meta">
              <div className="user-email" title={user?.email}>
                {user?.name || user?.email}
              </div>
              <div className="user-role">{user?.role}</div>
            </div>
            <button className="icon-button" onClick={() => void logout()} title="Sign out" aria-label="Sign out">
              <LogOut size={14} />
            </button>
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button className="icon-button mobile-menu" onClick={() => setOpen((value) => !value)} aria-label="Toggle navigation">
            <Menu size={16} />
          </button>
          <div>
            <div className="topbar-crumb">Babushka</div>
            <div className="topbar-title">Dual-workflow security operations</div>
          </div>
          <div className="topbar-spacer" />
          <div className="conn-pill" title={statusLabel}>
            <span className={`dot ${dotClass}`} />
            {statusLabel}
          </div>
          <div className="conn-pill" title="This session">
            <Activity size={13} />
            <span className="mono xsmall">{user?.role}</span>
          </div>
        </header>

        {user?.mustChangePassword ? (
          <div style={{ padding: '10px 28px 0' }}>
            <div className="alert alert-warning">
              <ShieldAlert size={16} />
              <span>
                Your account still uses its initial password. Change it in <NavLink to="/settings" style={{ textDecoration: 'underline' }}>Settings</NavLink> before
                continuing regular operations.
              </span>
            </div>
          </div>
        ) : null}

        <main className="content">{children}</main>
      </div>
    </div>
  );
}
