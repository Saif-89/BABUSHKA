import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  BellRing,
  Bug,
  Crosshair,
  Database,
  Plug,
  Radar,
  ScanLine,
  Server,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { api, errorMessage } from '../lib/api';
import type { DashboardData } from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import { Badge, Card, CardHead, EmptyState, ErrorState, LoadingBlock, SeverityBadge, Stat } from '../components/ui';

const severityColors: Record<string, string> = {
  critical: '#f87171',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#60a5fa',
  informational: '#94a3b8',
};

export function DashboardPage() {
  const query = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => api.get<DashboardData>('/dashboard'),
    refetchInterval: 30_000,
  });

  if (query.isLoading) {
    return (
      <div className="stack">
        <div className="grid grid-4">
          {Array.from({ length: 4 }).map((_, index) => (
            <Card key={index}>
              <LoadingBlock rows={2} />
            </Card>
          ))}
        </div>
        <Card>
          <LoadingBlock rows={7} />
        </Card>
      </div>
    );
  }

  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  const severityData = data.reactive.alertsBySeverity
    .map((entry) => ({ name: titleCase(entry.severity), key: entry.severity, value: entry.count }))
    .sort((a, b) => b.value - a.value);
  const totalAlerts = severityData.reduce((sum, entry) => sum + entry.value, 0);
  const configured = data.integrationSummary?.configured ?? 0;
  const connected = data.integrationSummary?.connected ?? 0;
  const needsSetup = connected === 0;
  const unavailableCore = ['wazuh', 'tracecat']
    .map((key) => data.integrations.find((integration) => integration.key === key))
    .filter((integration) => integration && integration.state !== 'connected');

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Operations overview</h1>
          <p className="page-desc">
            Reactive detection and proactive posture in one view. All figures are read from the platform database; nothing
            is estimated or simulated.
          </p>
        </div>
        <div className="page-actions">
          <span className="xsmall dim">Updated {timeAgo(data.generatedAt)}</span>
        </div>
      </div>

      {needsSetup || unavailableCore.length > 0 ? (
        <div className="alert alert-warning">
          <Plug size={16} />
          <span>
            {needsSetup ? <strong>No integration is connected yet. </strong> : <strong>Core data/workflow connectors need attention. </strong>}
            {unavailableCore.length > 0
              ? `${unavailableCore.map((integration) => `${integration?.name}: ${integration?.state}`).join('; ')}. `
              : `${configured} of ${data.integrationSummary?.total ?? 0} integrations are configured. `}
            Open <Link to="/integrations" style={{ textDecoration: 'underline' }}>Integrations</Link>, restore the unavailable services,
            then run <em>Test all</em>. Metrics below show stored data and remain empty until events and workflows actually run.
          </span>
        </div>
      ) : null}

      <div className="grid grid-4">
        <Stat
          label="Alerts · 24 h"
          value={data.reactive.alerts24h}
          hint={`${data.reactive.workflows24h} workflow executions in the same window`}
          icon={<BellRing size={18} />}
        />
        <Stat
          label="Open incidents"
          value={data.reactive.openIncidents}
          hint={`${data.reactive.recentAlerts.length} most recent alerts shown below`}
          tone={data.reactive.openIncidents > 0 ? 'high' : undefined}
          icon={<ShieldAlert size={18} />}
        />
        <Stat
          label="Open findings"
          value={data.proactive.findingsOpen}
          hint={`${data.proactive.assets} assets in inventory`}
          tone={data.proactive.findingsOpen > 0 ? 'medium' : undefined}
          icon={<Bug size={18} />}
        />
        <Stat
          label="Remediation pending"
          value={data.remediation.pendingProposals}
          hint={
            data.remediation.executionEnabled
              ? `${data.remediation.failedExecutions7d} failed executions in 7 days`
              : 'Execution disabled by configuration'
          }
          tone={data.remediation.pendingProposals > 0 ? 'high' : 'success'}
          icon={<Wrench size={18} />}
        />
      </div>

      <div className="grid grid-2-1">
        <Card>
          <CardHead
            title="Alert severity · last 24 hours"
            subtitle="Normalised from Wazuh, Suricata, Fail2ban and generic webhooks"
            actions={<Link className="btn btn-sm btn-ghost" to="/alerts">Open alerts</Link>}
          />
          <div className="card-body">
            {totalAlerts === 0 ? (
              <EmptyState
                title="No alerts in the last 24 hours"
                description="If telemetry is expected, confirm Wazuh forwards to /api/v1/ingest/wazuh and that the HMAC secret matches."
                action={<Link to="/integrations" className="btn btn-sm">Check integrations</Link>}
              />
            ) : (
              <div className="grid grid-2" style={{ alignItems: 'center' }}>
                <div style={{ height: 220 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={severityData} dataKey="value" nameKey="name" innerRadius={58} outerRadius={88} paddingAngle={2} stroke="none">
                        {severityData.map((entry) => (
                          <Cell key={entry.key} fill={severityColors[entry.key] ?? '#64748b'} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: '#0b1421',
                          border: '1px solid #263d57',
                          borderRadius: 8,
                          fontSize: 12,
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="stack-sm">
                  {severityData.map((entry) => (
                    <div key={entry.key} className="row-between">
                      <span className="row" style={{ gap: 8 }}>
                        <span
                          style={{
                            width: 8,
                            height: 8,
                            borderRadius: 2,
                            background: severityColors[entry.key] ?? '#64748b',
                            display: 'inline-block',
                          }}
                        />
                        <span className="small">{entry.name}</span>
                      </span>
                      <span className="mono small">{entry.value}</span>
                    </div>
                  ))}
                  <div className="row-between" style={{ borderTop: '1px solid var(--border)', paddingTop: 8 }}>
                    <span className="small muted">Total</span>
                    <span className="mono small">{totalAlerts}</span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </Card>

        <Card>
          <CardHead
            title="Integration health"
            subtitle={`${connected} connected · ${configured} configured · ${data.integrationSummary?.total ?? 0} total`}
            actions={<Link className="btn btn-sm btn-ghost" to="/integrations">Manage</Link>}
          />
          <div className="card-body tight">
            <div className="stack-sm" style={{ padding: 14 }}>
              {data.integrations.slice(0, 9).map((integration) => (
                <div key={integration.key} className="row-between">
                  <div style={{ minWidth: 0 }}>
                    <div className="small cell-strong">{integration.name}</div>
                    <div className="xsmall dim">{integration.category}</div>
                  </div>
                  <Badge value={integration.state} />
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>

      <div className="grid grid-2-1">
        <Card>
          <CardHead
            title="Recent alerts"
            subtitle="Newest normalised alerts across all sources"
            actions={<Link className="btn btn-sm btn-ghost" to="/alerts">View all</Link>}
          />
          <div className="table-wrap">
            {data.reactive.recentAlerts.length === 0 ? (
              <EmptyState title="No alerts stored yet" description="Alerts appear here as soon as the ingest endpoint accepts a signed event." />
            ) : (
              <table className="data">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Time</th>
                    <th>Rule</th>
                    <th>Asset</th>
                    <th>Source</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {data.reactive.recentAlerts.map((alert) => (
                    <tr key={alert._id} className="clickable">
                      <td>
                        <SeverityBadge value={alert.severity} />
                      </td>
                      <td className="cell-muted" title={formatDate(alert.timestamp)}>
                        {timeAgo(alert.timestamp)}
                      </td>
                      <td className="cell-truncate">
                        <Link to={`/alerts/${alert._id}`} className="cell-strong">
                          {alert.rule?.description ?? alert.eventId}
                        </Link>
                        <div className="xsmall dim">{alert.rule?.id ? `Rule ${alert.rule.id}` : alert.eventType}</div>
                      </td>
                      <td className="cell-muted">{alert.asset?.hostname ?? '—'}</td>
                      <td className="cell-muted small">{alert.source}</td>
                      <td>
                        <Badge value={alert.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>

        <div className="stack">
          <Card>
            <CardHead title="Proactive snapshot" subtitle="Assessments, hunting and intel freshness" />
            <div className="card-body">
              <div className="grid grid-2" style={{ gap: 12 }}>
                <MiniStat icon={<Server size={15} />} label="Assets" value={data.proactive.assets} />
                <MiniStat icon={<Database size={15} />} label="Intel indicators" value={data.proactive.intelActive} />
                <MiniStat icon={<ScanLine size={15} />} label="Assessments · 7d" value={data.proactive.assessments7d} />
                <MiniStat icon={<Crosshair size={15} />} label="Hunts · 7d" value={data.proactive.hunts7d} />
                <MiniStat icon={<Radar size={15} />} label="Open hunt results" value={data.proactive.openHuntResults} />
                <MiniStat icon={<Sparkles size={15} />} label="AI analyses · 7d" value={data.ai.analyses7d} />
              </div>

              <div className="stack-sm mt-16">
                <div className="row-between small">
                  <span className="dim">Last assessment</span>
                  <span>
                    {data.proactive.lastAssessment ? (
                      <span className="row" style={{ gap: 6 }}>
                        <Badge value={data.proactive.lastAssessment.status} />
                        <span className="xsmall dim">{timeAgo(data.proactive.lastAssessment.finishedAt)}</span>
                      </span>
                    ) : (
                      'none yet'
                    )}
                  </span>
                </div>
                <div className="row-between small">
                  <span className="dim">Last hunt</span>
                  <span>
                    {data.proactive.lastHunt ? (
                      <span className="row" style={{ gap: 6 }}>
                        <Badge value={data.proactive.lastHunt.status} />
                        <span className="xsmall dim">{timeAgo(data.proactive.lastHunt.finishedAt)}</span>
                      </span>
                    ) : (
                      'none yet'
                    )}
                  </span>
                </div>
                <div className="row-between small">
                  <span className="dim">Worker queue</span>
                  <span className="mono xsmall">
                    {data.worker?.running ?? 0} running · {data.worker?.processed ?? 0} processed
                  </span>
                </div>
                <div className="row-between small">
                  <span className="dim">Scheduler</span>
                  <Badge value={data.scheduler?.enabled ? 'connected' : 'disabled'} />
                </div>
              </div>
            </div>
          </Card>

          {data.proactive.agentStatus.length > 0 ? (
            <Card>
              <CardHead title="Agent status" subtitle="Wazuh agent connectivity" />
              <div className="card-body stack-sm">
                {data.proactive.agentStatus.map((entry) => (
                  <div key={entry.status} className="row-between">
                    <Badge value={entry.status} />
                    <span className="mono small">{entry.count}</span>
                  </div>
                ))}
              </div>
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function MiniStat({ icon, label, value }: { icon: React.ReactNode; label: string; value: number }) {
  return (
    <div style={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 9, padding: '10px 12px' }}>
      <div className="row xsmall dim" style={{ gap: 6 }}>
        {icon}
        {label}
      </div>
      <div className="mono" style={{ fontSize: 19, marginTop: 4 }}>
        {value}
      </div>
    </div>
  );
}
