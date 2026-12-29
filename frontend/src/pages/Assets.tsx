import { useDeferredValue, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Database, RefreshCw, Search, Server } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { AssetRow, FindingRow, Paginated } from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  DefinitionList,
  EmptyState,
  ErrorState,
  LoadingBlock,
  Pagination,
  SeverityBadge,
  Stat,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface AssetSummary {
  total: number;
  healthyAgents: number;
  disconnectedAgents: number;
  neverConnected: number;
  coverage: Record<string, number>;
  byOs: Array<{ name: string; count: number }>;
  byCriticality: Array<{ name: string; count: number }>;
}

export function AssetsPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [criticality, setCriticality] = useState('');

  const summary = useQuery({
    queryKey: ['asset-summary'],
    queryFn: () => api.get<AssetSummary>('/assets/summary'),
  });

  const query = useQuery({
    queryKey: ['assets', { page, search: deferredSearch, criticality }],
    queryFn: () =>
      api.get<Paginated<AssetRow>>('/assets', {
        page,
        pageSize: 25,
        search: deferredSearch || undefined,
        criticality: criticality || undefined,
      }),
    placeholderData: (previous) => previous,
  });

  const sync = useMutation({
    mutationFn: () => api.post<{ total: number; created: number; updated: number; failed: number; errors: string[] }>('/assets/sync', { refreshInventory: false }),
    onSuccess: (result) => {
      toast.success(`Wazuh inventory synchronised: ${result.created} created, ${result.updated} updated, ${result.failed} failed.`);
      if (result.errors.length > 0) toast.error(`${result.errors.length} asset(s) could not be synchronised. Check the workflow log.`);
      void queryClient.invalidateQueries({ queryKey: ['assets'] });
      void queryClient.invalidateQueries({ queryKey: ['asset-summary'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Assets</h1>
          <p className="page-desc">
            Inventory sourced from Wazuh agents and syscollector. Criticality and environment are operator-owned metadata used
            by assessment and hunting scope.
          </p>
        </div>
        <div className="page-actions">
          {can('assets:write') ? (
            <button className="btn" onClick={() => sync.mutate()} disabled={sync.isPending}>
              {sync.isPending ? <span className="spinner" /> : <RefreshCw size={15} />} Sync from Wazuh
            </button>
          ) : null}
        </div>
      </div>

      <div className="grid grid-4">
        <Stat label="Assets" value={summary.data?.total ?? '—'} icon={<Server size={18} />} />
        <Stat label="Healthy agents" value={summary.data?.healthyAgents ?? '—'} tone="success" />
        <Stat label="Disconnected" value={summary.data?.disconnectedAgents ?? '—'} tone={(summary.data?.disconnectedAgents ?? 0) > 0 ? 'high' : undefined} />
        <Stat label="Never connected" value={summary.data?.neverConnected ?? '—'} tone={(summary.data?.neverConnected ?? 0) > 0 ? 'medium' : undefined} />
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <div className="search-box">
              <Search />
              <input
                className="input"
                placeholder="Search hostname, IP, OS…"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(1);
                }}
              />
            </div>
            <select className="select" value={criticality} onChange={(event) => { setCriticality(event.target.value); setPage(1); }}>
              <option value="">All criticalities</option>
              {['critical', 'high', 'medium', 'low'].map((value) => (
                <option key={value} value={value}>{titleCase(value)}</option>
              ))}
            </select>
          </div>
        </div>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={8} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              title="No assets in inventory"
              description="Run “Sync from Wazuh” once the Wazuh integration is configured and connected. Inventory is never seeded with placeholder hosts."
            />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Host</th><th>Agent</th><th>OS</th><th>Criticality</th><th>Environment</th><th>Last seen</th><th>Findings</th></tr>
              </thead>
              <tbody>
                {query.data?.items.map((asset) => (
                  <tr key={asset._id} className="clickable" onClick={() => navigate(`/assets/${encodeURIComponent(asset.assetId)}`)}>
                    <td>
                      <div className="cell-strong">{asset.displayName || asset.hostname}</div>
                      <div className="xsmall dim mono">{asset.ip ?? asset.assetId}</div>
                    </td>
                    <td><Badge value={asset.agent?.status ?? 'unknown'} /></td>
                    <td className="cell-muted small">{asset.os?.name ?? '—'} {asset.os?.version ?? ''}</td>
                    <td><Badge value={asset.criticality} /></td>
                    <td className="cell-muted small">{titleCase(asset.environment)}</td>
                    <td className="cell-muted small" title={formatDate(asset.lastSeenAt)}>{timeAgo(asset.lastSeenAt)}</td>
                    <td>
                      {(asset.openFindings ?? 0) > 0 ? (
                        <span className="badge badge-warning">{asset.openFindings}</span>
                      ) : (
                        <span className="xsmall dim">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {query.data ? <Pagination page={page} pageSize={25} total={query.data.total} onPage={setPage} /> : null}
      </Card>
    </div>
  );
}

export function AssetDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'overview' | 'findings' | 'inventory' | 'manage'>('overview');
  const [refreshInventory, setRefreshInventory] = useState(false);

  const query = useQuery({
    queryKey: ['asset', id],
    queryFn: () => api.get<AssetRow>(`/assets/${encodeURIComponent(id)}`),
    enabled: Boolean(id),
  });

  const inventoryMutation = useMutation({
    mutationFn: () => api.post<{ packages: number; ports: number }>(`/assets/${encodeURIComponent(id)}/refresh-inventory`, {}),
    onSuccess: (result) => {
      toast.success(`Inventory refreshed: ${result.packages} packages, ${result.ports} ports.`);
      void queryClient.invalidateQueries({ queryKey: ['asset', id] });
    },
    onError: (err) => {
      setRefreshInventory(false);
      toast.error(errorMessage(err));
    },
  });

  const update = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/assets/${encodeURIComponent(id)}`, body),
    onSuccess: () => {
      toast.success('Asset metadata updated.');
      void queryClient.invalidateQueries({ queryKey: ['asset', id] });
      void queryClient.invalidateQueries({ queryKey: ['assets'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const asset = query.data;
  if (!asset) return null;

  const inventory = (asset.inventory ?? {}) as Record<string, any>;
  const packages = (inventory.packages ?? []) as Array<Record<string, unknown>>;
  const ports = (inventory.ports ?? []) as Array<Record<string, any>>;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/assets" className="row small dim" style={{ gap: 6, marginBottom: 6 }}>
            <ArrowLeft size={13} /> Back to assets
          </Link>
          <h1 className="page-title">{asset.displayName || asset.hostname}</h1>
          <p className="page-desc">
            {asset.assetId} · {asset.ip ?? 'no address recorded'} · last seen {timeAgo(asset.lastSeenAt)}
          </p>
        </div>
        <div className="page-actions">
          <Badge value={asset.agent?.status ?? 'unknown'} />
          <Badge value={asset.criticality} />
          {can('assets:write') ? (
            <button className="btn" onClick={() => inventoryMutation.mutate()} disabled={inventoryMutation.isPending}>
              {inventoryMutation.isPending ? <span className="spinner" /> : <Database size={15} />} Refresh inventory
            </button>
          ) : null}
        </div>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'findings', label: 'Findings', count: asset.findings?.length },
          { id: 'inventory', label: 'Inventory', count: packages.length + ports.length },
          { id: 'manage', label: 'Manage' },
        ]}
      />

      {tab === 'overview' ? (
        <div className="detail-grid">
          <div className="stack">
            <Card>
              <CardHead title="Host profile" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Hostname', value: asset.hostname },
                    { label: 'Display name', value: asset.displayName ?? '—' },
                    { label: 'Asset ID', value: <span className="mono">{asset.assetId}</span> },
                    { label: 'IP address', value: asset.ip ?? '—' },
                    { label: 'OS', value: [asset.os?.name, asset.os?.version, asset.os?.platform].filter(Boolean).join(' ') || '—' },
                    { label: 'Kernel', value: asset.os?.kernel ?? '—' },
                    { label: 'Environment', value: titleCase(asset.environment) },
                    { label: 'Criticality', value: <Badge value={asset.criticality} /> },
                    { label: 'Scan enabled', value: asset.scanEnabled ? 'Yes' : 'No' },
                    { label: 'Tags', value: asset.tags?.join(', ') || '—' },
                  ]}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="Operator notes" />
              <div className="card-body">
                <p className="small" style={{ whiteSpace: 'pre-wrap', color: 'var(--text-muted)' }}>{asset.notes || 'No notes recorded.'}</p>
              </div>
            </Card>
          </div>

          <div className="stack">
            <Card>
              <CardHead title="Wazuh agent" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Agent ID', value: asset.agent?.id ?? '—' },
                    { label: 'Status', value: <Badge value={asset.agent?.status} /> },
                    { label: 'Version', value: asset.agent?.version ?? '—' },
                    { label: 'Last keepalive', value: formatDate(asset.agent?.lastKeepAlive) },
                  ]}
                />
              </div>
            </Card>
            <Card>
              <CardHead title="Monitoring coverage" />
              <div className="card-body stack-sm">
                {Object.entries((inventory.monitoring as Record<string, boolean> | undefined) ?? {}).length === 0 ? (
                  <div className="small dim">Coverage data has not been collected yet.</div>
                ) : (
                  Object.entries((inventory.monitoring as Record<string, boolean>) ?? {}).map(([key, value]) => (
                    <div key={key} className="row-between">
                      <span className="small muted">{titleCase(key)}</span>
                      <Badge value={value ? 'connected' : 'disabled'} />
                    </div>
                  ))
                )}
              </div>
            </Card>
          </div>
        </div>
      ) : null}

      {tab === 'findings' ? (
        <Card>
          <CardHead title="Findings for this asset" subtitle="Open and historical posture findings" />
          <div className="table-wrap">
            {(asset.findings?.length ?? 0) === 0 ? (
              <EmptyState title="No findings recorded" description="Run an assessment or wait for the scheduled proactive workflow." />
            ) : (
              <table className="data">
                <thead>
                  <tr><th>Severity</th><th>Title</th><th>Category</th><th>Source</th><th>Status</th><th>Detected</th></tr>
                </thead>
                <tbody>
                  {asset.findings?.map((finding) => (
                    <tr key={finding._id}>
                      <td><SeverityBadge value={finding.severity} /></td>
                      <td><Link className="cell-strong" to={`/findings/${finding._id}`}>{finding.title}</Link></td>
                      <td className="cell-muted small">{titleCase(finding.category)}</td>
                      <td className="cell-muted small">{finding.source}</td>
                      <td><Badge value={finding.status} /></td>
                      <td className="cell-muted small">{timeAgo(finding.lastDetectedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      ) : null}

      {tab === 'inventory' ? (
        <div className="stack">
          <Card>
            <CardHead title="Installed packages" subtitle={`${packages.length} records collected by syscollector`} />
            <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
              {packages.length === 0 ? (
                <EmptyState title="No package inventory" description="Refresh inventory to query Wazuh syscollector." />
              ) : (
                <table className="data">
                  <thead><tr><th>Name</th><th>Version</th><th>Architecture</th><th>Vendor</th></tr></thead>
                  <tbody>
                    {packages.slice(0, 500).map((entry, index) => (
                      <tr key={index}>
                        <td className="cell-strong">{String(entry.name ?? '—')}</td>
                        <td className="cell-mono">{String(entry.version ?? '—')}</td>
                        <td className="cell-muted small">{String(entry.architecture ?? '—')}</td>
                        <td className="cell-muted small">{String(entry.vendor ?? '—')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Card>
          <Card>
            <CardHead title="Open ports" subtitle={`${ports.length} listeners reported`} />
            <div className="table-wrap">
              {ports.length === 0 ? (
                <EmptyState title="No port inventory" />
              ) : (
                <table className="data">
                  <thead><tr><th>Local</th><th>Protocol</th><th>Process</th><th>State</th></tr></thead>
                  <tbody>
                    {ports.map((entry, index) => (
                      <tr key={index}>
                        <td className="cell-mono">{String(entry.local?.ip ?? '')}:{String(entry.local?.port ?? '')}</td>
                        <td className="cell-muted">{String(entry.protocol ?? '—')}</td>
                        <td className="cell-muted small">{String(entry.process ?? '—')}</td>
                        <td className="cell-muted small">{String(entry.state ?? '—')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'manage' ? (
        <Card>
          <CardHead title="Asset metadata" subtitle="Used to scope assessments and prioritise remediation" />
          <div className="card-body">
            <AssetManageForm
              asset={asset}
              disabled={!can('assets:write') || update.isPending}
              onSubmit={(body) => update.mutate(body)}
            />
          </div>
        </Card>
      ) : null}
    </div>
  );
}

function AssetManageForm({ asset, disabled, onSubmit }: { asset: AssetRow; disabled: boolean; onSubmit: (body: Record<string, unknown>) => void }) {
  const [criticality, setCriticality] = useState(asset.criticality ?? 'medium');
  const [environment, setEnvironment] = useState(asset.environment ?? 'lab');
  const [scanEnabled, setScanEnabled] = useState(Boolean(asset.scanEnabled));
  const [displayName, setDisplayName] = useState(asset.displayName ?? '');
  const [tags, setTags] = useState((asset.tags ?? []).join(', '));
  const [notes, setNotes] = useState(asset.notes ?? '');

  return (
    <div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Criticality</label>
          <select className="select" value={criticality} onChange={(event) => setCriticality(event.target.value)} disabled={disabled}>
            {['critical', 'high', 'medium', 'low'].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
          </select>
        </div>
        <div className="field">
          <label className="field-label">Environment</label>
          <select className="select" value={environment} onChange={(event) => setEnvironment(event.target.value)} disabled={disabled}>
            {['production', 'staging', 'development', 'lab', 'unknown'].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
          </select>
        </div>
      </div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Display name</label>
          <input className="input" value={displayName} onChange={(event) => setDisplayName(event.target.value)} disabled={disabled} />
        </div>
        <div className="field">
          <label className="field-label">Tags (comma separated)</label>
          <input className="input" value={tags} onChange={(event) => setTags(event.target.value)} disabled={disabled} />
        </div>
      </div>
      <div className="field">
        <label className="field-label">Notes</label>
        <textarea className="textarea" value={notes} onChange={(event) => setNotes(event.target.value)} disabled={disabled} />
      </div>
      <label className="row small muted" style={{ gap: 8, marginBottom: 14 }}>
        <input type="checkbox" checked={scanEnabled} onChange={(event) => setScanEnabled(event.target.checked)} disabled={disabled} />
        Include this asset in scheduled assessments and hunting scope
      </label>
      <button
        className="btn btn-primary"
        disabled={disabled}
        onClick={() =>
          onSubmit({
            criticality,
            environment,
            scanEnabled,
            displayName: displayName || undefined,
            tags: tags.split(',').map((tag) => tag.trim()).filter(Boolean),
            notes: notes || undefined,
          })
        }
      >
        Save metadata
      </button>
    </div>
  );
}
