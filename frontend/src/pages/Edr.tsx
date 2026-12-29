import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Database,
  FileSearch,
  ListChecks,
  MonitorSmartphone,
  Play,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type {
  DfirArtifact,
  DfirClientInfo,
  DfirCollection,
  DfirCollectionResults,
  DfirFlow,
  DfirOverview,
} from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  EmptyState,
  ErrorState,
  JsonView,
  LoadingBlock,
  Modal,
  SeverityBadge,
  Stat,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

const ONLINE_WINDOW_MS = 5 * 60 * 1000;
const ACTIVE_FLOW_STATES = ['RUNNING', 'PENDING', 'IN_PROGRESS', 'UNSTARTED', 'PAUSED'];

function isOnline(client: DfirClientInfo): boolean {
  return Boolean(client.lastSeenAt && Date.now() - Date.parse(client.lastSeenAt) <= ONLINE_WINDOW_MS);
}

function isActiveFlow(collection: DfirCollection): boolean {
  return ACTIVE_FLOW_STATES.includes(String(collection.state || '').toUpperCase());
}

export function EdrPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [flowsFor, setFlowsFor] = useState<DfirClientInfo | null>(null);
  const [collectFor, setCollectFor] = useState<DfirClientInfo | null>(null);
  const [resultsFor, setResultsFor] = useState<DfirCollection | null>(null);

  const overview = useQuery({
    queryKey: ['dfir-overview'],
    queryFn: () => api.get<DfirOverview>('/dfir/overview'),
    refetchInterval: 30_000,
  });

  if (overview.isLoading) return <LoadingBlock rows={10} />;
  if (overview.isError) return <ErrorState message={errorMessage(overview.error)} onRetry={() => void overview.refetch()} />;

  const data = overview.data;
  const clients = [...(data?.clients ?? [])].sort((a, b) => String(b.lastSeenAt ?? '').localeCompare(String(a.lastSeenAt ?? '')));
  const onlineCount = clients.filter(isOnline).length;
  const collections = data?.collections ?? [];
  const artifacts = data?.artifacts ?? [];
  const coverage = data?.coverage ?? [];
  const liveCovered = coverage.filter((entry) => entry.edrCovered && entry.velociraptorOnline && entry.wazuhStatus === 'active').length;
  const waiting = collections.filter(isActiveFlow).length;
  const clientById = new Map(clients.map((client) => [client.id, client]));
  const hostFor = (clientId: string) => clientById.get(clientId)?.hostname ?? clientId;
  const alerts = data?.recentNetworkAlerts ?? [];
  const recentDecisions = data?.recentDecisions ?? [];
  const canCollect = can('dfir:collect');

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">EDR &amp; DFIR</h1>
          <p className="page-desc">
            Velociraptor endpoint visibility and forensic collection orchestrated through Babushka. Collections are restricted
            to an allow-listed artifact catalogue, require the <code>dfir:collect</code> permission, and every request is
            written to the tamper-evident audit chain. Raw VQL is never accepted.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={() => void overview.refetch()} disabled={overview.isFetching}>
            {overview.isFetching ? <span className="spinner" /> : <RefreshCw size={15} />} Refresh
          </button>
        </div>
      </div>

      {data && !data.connected ? (
        <div className="alert alert-danger">
          <AlertTriangle size={16} />
          <span>
            <strong>Velociraptor DFIR is not connected.</strong> {data.error ?? data.integration?.message ?? 'The DFIR wrapper did not respond.'}
            {data.integration?.missing?.length ? ` Missing: ${data.integration.missing.join(', ')}.` : ''}
          </span>
        </div>
      ) : null}

      <div className="grid grid-4">
        <Stat
          label="Live EDR coverage"
          value={`${liveCovered}/${coverage.length}`}
          hint="assets with an active Wazuh agent and a Velociraptor client seen in the last 5 minutes"
          tone={coverage.length > 0 && liveCovered === coverage.length ? 'success' : undefined}
          icon={<MonitorSmartphone size={18} />}
        />
        <Stat
          label="DFIR clients"
          value={clients.length}
          hint={`${onlineCount} online now · ${clients.length - onlineCount} offline historical enrolment(s)`}
          tone={onlineCount > 0 ? 'success' : 'high'}
          icon={<Server size={18} />}
        />
        <Stat label="Allow-listed artifacts" value={artifacts.length} hint="no raw VQL accepted" icon={<ListChecks size={18} />} />
        <Stat
          label="Collections recorded"
          value={collections.length}
          hint={waiting > 0 ? `${waiting} awaiting a client · ${collections.length - waiting} closed` : 'all flows finished or closed'}
          tone={waiting > 0 ? 'medium' : undefined}
          icon={<FileSearch size={18} />}
        />
      </div>

      <div className="grid grid-2-1">
        <Card>
          <CardHead title="Endpoint coverage" subtitle="Managed assets joined with Wazuh agent status and Velociraptor enrolment" />
          <div className="table-wrap">
            {coverage.length === 0 ? (
              <EmptyState title="No managed assets" description="Assets are synced from the Wazuh manager. Enrol an endpoint in Velociraptor to extend coverage." />
            ) : (
              <table className="data compact">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Operating system</th>
                    <th>Wazuh agent</th>
                    <th>Velociraptor client</th>
                    <th>EDR</th>
                  </tr>
                </thead>
                <tbody>
                  {coverage.map((asset) => {
                    const covered = asset.edrCovered && asset.velociraptorOnline && asset.wazuhStatus === 'active';
                    return (
                      <tr key={asset.assetId}>
                        <td>
                          <div className="cell-strong">{asset.hostname}</div>
                          <div className="xsmall dim mono">{asset.ip ?? asset.assetId}</div>
                        </td>
                        <td className="cell-muted small">{asset.os ?? '—'}</td>
                        <td>
                          <div className="row" style={{ gap: 6 }}>
                            <span className="mono small">{asset.wazuhAgent ?? '—'}</span>
                            {asset.wazuhStatus ? <Badge value={asset.wazuhStatus} /> : null}
                          </div>
                        </td>
                        <td>
                          {asset.velociraptorClientId ? (
                            <>
                              <div className="row" style={{ gap: 6 }}>
                                <span className="mono xsmall">{asset.velociraptorClientId}</span>
                                <Badge value={asset.velociraptorOnline ? 'online' : 'offline'} />
                              </div>
                              {!asset.velociraptorOnline && asset.velociraptorLastSeenAt ? (
                                <div className="xsmall dim">last seen {timeAgo(asset.velociraptorLastSeenAt)}</div>
                              ) : null}
                            </>
                          ) : (
                            <span className="dim small">not enrolled</span>
                          )}
                        </td>
                        <td>
                          <Badge value={covered ? 'covered' : asset.edrCovered ? 'offline' : 'not covered'} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </Card>

        <Card>
          <CardHead title="From detection to decision" subtitle="Latest network alerts and the decisions they produced" />
          <div className="card-body stack">
            <div>
              <div className="field-label">Recent network / endpoint alerts</div>
              {alerts.length === 0 ? (
                <div className="small dim">No recent network alerts are stored.</div>
              ) : (
                <div className="stack-sm">
                  {alerts.slice(0, 3).map((alert) => (
                    <Link key={alert._id} to={`/alerts/${alert._id}`} className="subpanel" style={{ display: 'block' }}>
                      <div className="row-between" style={{ gap: 8 }}>
                        <SeverityBadge value={alert.severity} />
                        <span className="xsmall dim" title={formatDate(alert.timestamp)}>
                          {timeAgo(alert.timestamp)}
                        </span>
                      </div>
                      <div className="small cell-strong" style={{ marginTop: 6 }}>
                        {alert.rule?.description ?? alert.eventId}
                      </div>
                      <div className="xsmall dim" style={{ marginTop: 3 }}>
                        {alert.source} · {titleCase(alert.eventType)} · {alert.asset?.hostname ?? alert.asset?.ip ?? 'unknown asset'}
                      </div>
                      <div className="row" style={{ gap: 6, marginTop: 6 }}>
                        {alert.workflow?.shuffleStatus ? <Badge value={alert.workflow.shuffleStatus} /> : null}
                        {alert.workflow?.status ? <span className="xsmall dim">Tracecat: {alert.workflow.status}</span> : null}
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </div>
            <div>
              <div className="field-label">Recent decisions</div>
              {recentDecisions.length === 0 ? (
                <div className="small dim">No decisions exist yet.</div>
              ) : (
                <div className="stack-sm">
                  {recentDecisions.map((decision) => (
                    <Link key={decision._id} to={`/decisions/${decision.decisionId}`} className="row-between" style={{ gap: 10, alignItems: 'flex-start' }}>
                      <div style={{ minWidth: 0 }}>
                        <div className="small cell-strong cell-truncate">{decision.title}</div>
                        <div className="xsmall dim mono">
                          {decision.srcIp ?? '—'} → {decision.targetHostname ?? '—'}
                        </div>
                      </div>
                      <Badge value={decision.status} />
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </div>
        </Card>
      </div>

      <Card>
        <CardHead
          title="Enrolled endpoints"
          subtitle={`${clients.length} Velociraptor enrolment(s): ${onlineCount} online (seen in the last 5 minutes), ${clients.length - onlineCount} offline. Live enrolments are listed first.`}
        />
        <div className="table-wrap">
          {clients.length === 0 ? (
            <EmptyState
              title="No Velociraptor clients are enrolled"
              description="Install the Velociraptor agent on managed endpoints to enable live forensics, flow history and artifact collection."
            />
          ) : (
            <table className="data compact">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Client ID</th>
                  <th>Platform</th>
                  <th>Last seen</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {clients.map((client) => {
                  const online = isOnline(client);
                  return (
                    <tr key={client.id}>
                      <td>
                        <div className="cell-strong">{client.hostname}</div>
                        <div className="xsmall dim">
                          {client.fqdn}
                          {client.ip ? ` · ${client.ip}` : ''}
                        </div>
                      </td>
                      <td>
                        <div className="cell-mono small">{client.id}</div>
                        <Badge value={online ? 'online' : 'offline'} />
                      </td>
                      <td className="cell-muted small">
                        {titleCase(client.system)} {client.release} · {client.architecture} · agent v{client.agentVersion}
                      </td>
                      <td className="cell-muted small" title={formatDate(client.lastSeenAt)}>
                        {timeAgo(client.lastSeenAt)}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <button className="btn btn-sm" onClick={() => setFlowsFor(client)}>
                            <FileSearch size={13} /> Flows
                          </button>
                          <button
                            className="btn btn-sm btn-primary"
                            onClick={() => setCollectFor(client)}
                            disabled={!canCollect || !data?.connected}
                            title={canCollect ? 'Collect an allow-listed artifact' : 'Requires dfir:collect (analyst or administrator)'}
                          >
                            <Play size={13} /> Collect
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
        {!canCollect ? (
          <div className="card-body small dim" style={{ paddingTop: 10 }}>
            Your role can view endpoints, flows and collection results. Requesting a new DFIR collection requires{' '}
            <code>dfir:collect</code> (analyst or administrator).
          </div>
        ) : null}
      </Card>

      <Card>
        <CardHead
          title="DFIR collections"
          subtitle="Investigation-triggered and manually requested artifact collections, newest first. State is reconciled against Velociraptor's live flow list on every refresh."
        />
        <div className="table-wrap">
          {collections.length === 0 ? (
            <EmptyState
              title="No DFIR collections have been requested"
              description="Run an investigation from the Decision Desk, or collect an allow-listed artifact from an enrolled endpoint."
            />
          ) : (
            <table className="data compact">
              <thead>
                <tr>
                  <th>Artifact / flow</th>
                  <th>Endpoint</th>
                  <th>State</th>
                  <th>Reason</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {collections.map((collection) => {
                  const client = clientById.get(collection.clientId);
                  const active = isActiveFlow(collection);
                  const clientOffline = active && (!client || !isOnline(client));
                  return (
                    <tr key={collection.id}>
                      <td>
                        <div className="cell-strong mono small">{collection.artifact}</div>
                        <div className="xsmall dim mono">
                          {collection.id} · {collection.flowId ?? 'no flow'}
                        </div>
                      </td>
                      <td>
                        <div className="cell-strong small">{client?.hostname ?? collection.clientId}</div>
                        <div className="xsmall dim">
                          by {collection.requestedBy ?? '—'}
                          {client ? ` · client last seen ${timeAgo(client.lastSeenAt)}` : ''}
                        </div>
                      </td>
                      <td>
                        <Badge value={collection.state} />
                        {typeof collection.totalCollectedRows === 'number' ? (
                          <div className="xsmall dim">{collection.totalCollectedRows} row(s) collected</div>
                        ) : null}
                        {clientOffline ? (
                          <div className="xsmall" style={{ color: 'var(--accent-2)', marginTop: 3 }}>
                            queued; this client is not polling
                          </div>
                        ) : null}
                      </td>
                      <td className="cell-muted xsmall cell-wrap" style={{ minWidth: 140, maxWidth: 200 }}>
                        {collection.reason || '—'}
                      </td>
                      <td className="cell-muted xsmall" title={formatDate(collection.createdAt)}>
                        {timeAgo(collection.createdAt)}
                      </td>
                      <td>
                        <button className="btn btn-sm" onClick={() => setResultsFor(collection)}>
                          <Database size={13} /> Results
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </Card>

      <Card>
        <CardHead
          title="Allow-listed artifact catalogue"
          subtitle="The DFIR wrapper accepts only these artifacts; unknown names are rejected before touching an endpoint"
        />
        <div className="card-body">
          {artifacts.length === 0 ? (
            <div className="small dim">The artifact catalogue is unavailable while the DFIR wrapper is disconnected.</div>
          ) : (
            <div className="grid grid-2">
              {artifacts.map((artifact) => (
                <div key={artifact.name} className="subpanel">
                  <div className="row-between" style={{ gap: 10 }}>
                    <span className="mono small cell-strong">{artifact.name}</span>
                    <Badge value={artifact.category} />
                  </div>
                  <div className="xsmall dim" style={{ marginTop: 4 }}>
                    {artifact.label}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      {flowsFor ? <FlowsModal client={flowsFor} onClose={() => setFlowsFor(null)} /> : null}
      {collectFor ? (
        <CollectModal
          client={collectFor}
          artifacts={artifacts}
          onClose={() => setCollectFor(null)}
          onCollected={(collection) => {
            setResultsFor(collection);
            void queryClient.invalidateQueries({ queryKey: ['dfir-overview'] });
          }}
        />
      ) : null}
      {resultsFor ? <ResultsModal collection={resultsFor} onClose={() => setResultsFor(null)} /> : null}
    </div>
  );
}

function FlowsModal({ client, onClose }: { client: DfirClientInfo; onClose: () => void }) {
  const query = useQuery({
    queryKey: ['dfir-flows', client.id],
    queryFn: () => api.get<{ flows: DfirFlow[] }>(`/dfir/clients/${client.id}/flows`),
  });
  const flows = query.data?.flows ?? [];

  return (
    <Modal wide title="Velociraptor flows" subtitle={`${client.hostname} · ${client.id}`} onClose={onClose}>
      {query.isLoading ? (
        <LoadingBlock rows={5} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : flows.length === 0 ? (
        <EmptyState title="No flows recorded" description="Velociraptor has not run any flow on this endpoint yet." />
      ) : (
        <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
          <table className="data compact">
            <thead>
              <tr>
                <th>Flow</th>
                <th>State</th>
                <th>Artifacts</th>
                <th>Creator</th>
                <th>Created</th>
                <th>Completed</th>
                <th>Rows</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((flow) => (
                <tr key={flow.flowId}>
                  <td className="mono xsmall">{flow.flowId}</td>
                  <td>
                    <Badge value={flow.state} />
                  </td>
                  <td className="cell-muted small">{(flow.artifacts ?? []).join(', ') || '—'}</td>
                  <td className="cell-muted small">{flow.creator ?? '—'}</td>
                  <td className="cell-muted small">{formatDate(typeof flow.createdAt === 'string' ? flow.createdAt : null)}</td>
                  <td className="cell-muted small">{formatDate(typeof flow.completedAt === 'string' ? flow.completedAt : null)}</td>
                  <td className="mono small">{flow.totalCollectedRows ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Modal>
  );
}

function CollectModal({
  client,
  artifacts,
  onClose,
  onCollected,
}: {
  client: DfirClientInfo;
  artifacts: DfirArtifact[];
  onClose: () => void;
  onCollected: (collection: DfirCollection) => void;
}) {
  const toast = useToast();
  const [artifact, setArtifact] = useState(
    artifacts.find((entry) => entry.name === 'Generic.Client.Info')?.name ?? artifacts[0]?.name ?? '',
  );
  const [reason, setReason] = useState('');

  const mutation = useMutation({
    mutationFn: () =>
      api.post<{ collection: DfirCollection; results: unknown[] | null; rowCount: number }>(`/dfir/clients/${client.id}/collect`, {
        artifact,
        reason: reason.trim(),
        waitMs: 15000,
      }),
    onSuccess: (result) => {
      toast.success(
        `Collection ${result.collection.id} ${result.collection.state.toLowerCase()}; ${result.rowCount} row(s) returned.`,
      );
      onClose();
      onCollected(result.collection);
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const selected = artifacts.find((entry) => entry.name === artifact);
  const online = isOnline(client);

  return (
    <Modal
      title="Collect DFIR artifact"
      subtitle={`${client.hostname} · ${client.id}`}
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            onClick={() => mutation.mutate()}
            disabled={!artifact || reason.trim().length < 3 || mutation.isPending}
          >
            {mutation.isPending ? <span className="spinner" /> : <Play size={15} />} Collect artifact
          </button>
        </>
      }
    >
      <div className="alert alert-info" style={{ marginBottom: 14 }}>
        <ShieldCheck size={16} />
        <span>
          The request is limited to the allow-listed catalogue, requires <code>dfir:collect</code>, and is written to the audit
          chain with the artifact, reason and requesting account.
        </span>
      </div>
      {!online ? (
        <div className="alert alert-warning" style={{ marginBottom: 14 }}>
          <AlertTriangle size={16} />
          <span>
            This client last checked in {timeAgo(client.lastSeenAt)}. A collection queued for an offline endpoint stays{' '}
            <code>RUNNING</code> with zero rows until that endpoint reconnects.
          </span>
        </div>
      ) : null}
      <div className="field">
        <label className="field-label" htmlFor="dfir-artifact">
          Artifact
        </label>
        <select id="dfir-artifact" className="select" value={artifact} onChange={(event) => setArtifact(event.target.value)} disabled={mutation.isPending}>
          {artifacts.map((entry) => (
            <option key={entry.name} value={entry.name}>
              {entry.name} — {entry.label}
            </option>
          ))}
        </select>
        {selected ? (
          <div className="field-help">
            {titleCase(selected.category)} artifact · Velociraptor waits up to 15 s for the flow to finish before returning rows.
          </div>
        ) : null}
      </div>
      <div className="field">
        <label className="field-label" htmlFor="dfir-reason">
          Reason
        </label>
        <textarea
          id="dfir-reason"
          className="textarea"
          placeholder="Why is this collection needed? (e.g. decision dec_… triage of a flagged host)"
          value={reason}
          onChange={(event) => setReason(event.target.value)}
          disabled={mutation.isPending}
        />
        <div className="field-help">Minimum 3 characters. Stored with the collection request and in the audit log.</div>
      </div>
      {mutation.isError ? <div className="field-error">{errorMessage(mutation.error)}</div> : null}
    </Modal>
  );
}

function ResultsModal({ collection, onClose }: { collection: DfirCollection; onClose: () => void }) {
  const query = useQuery({
    queryKey: ['dfir-collection-results', collection.id],
    queryFn: () => api.get<DfirCollectionResults>(`/dfir/collections/${collection.id}/results`),
  });
  const data = query.data;

  return (
    <Modal wide title="Collection results" subtitle={`${collection.artifact} · ${collection.id}`} onClose={onClose}>
      {query.isLoading ? (
        <LoadingBlock rows={6} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : data ? (
        <div className="stack">
          <div className="row" style={{ gap: 8 }}>
            <Badge value={data.collection?.state ?? collection.state} />
            <span className="small muted">{data.rowCount} row(s) returned</span>
            <span className="xsmall dim mono">flow {data.collection?.flowId ?? collection.flowId}</span>
            <span className="grow" />
            <button className="btn btn-sm" onClick={() => void query.refetch()} disabled={query.isFetching}>
              {query.isFetching ? <span className="spinner" /> : <RefreshCw size={13} />} Refresh
            </button>
          </div>
          {collection.reason ? (
            <div className="xsmall dim">
              Requested by {collection.requestedBy ?? '—'} · {collection.reason}
            </div>
          ) : null}
          {data.rowCount === 0 ? (
            <div className="alert alert-info">
              <ShieldAlert size={16} />
              <span>
                No rows are available. The flow state reported by Velociraptor is{' '}
                <strong>{String(data.collection?.state ?? collection.state).toLowerCase()}</strong>. Rows appear only after the
                endpoint completes the flow — if its Velociraptor client is offline the collection stays queued. Nothing is
                simulated while waiting.
              </span>
            </div>
          ) : (
            <JsonView value={data.rows} maxHeight={460} />
          )}
        </div>
      ) : null}
    </Modal>
  );
}
