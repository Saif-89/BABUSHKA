import { useDeferredValue, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, FlaskConical, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { AlertDetail, AlertRow, Paginated } from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  DefinitionList,
  EmptyState,
  ErrorState,
  JsonView,
  LoadingBlock,
  Modal,
  Pagination,
  SeverityBadge,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

const severities = ['critical', 'high', 'medium', 'low', 'informational'];
const statuses = ['received', 'queued', 'processing', 'processed', 'processed_with_errors', 'failed', 'duplicate'];

export function AlertsPage() {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [source, setSource] = useState('');
  const [test, setTest] = useState<'all' | 'true' | 'false'>('false');
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [testOpen, setTestOpen] = useState(false);

  const query = useQuery({
    queryKey: ['alerts', { page, severity, status, source, test, search: deferredSearch }],
    queryFn: () =>
      api.get<Paginated<AlertRow>>('/alerts', {
        page,
        pageSize: 25,
        severity: severity || undefined,
        status: status || undefined,
        source: source || undefined,
        test: test === 'all' ? 'all' : test,
        search: deferredSearch || undefined,
      }),
    placeholderData: (previous) => previous,
  });

  const testMutation = useMutation({
    mutationFn: (payload: { source: string; body: Record<string, unknown> | null }) =>
      api.post<{ alertId: string; duplicate: boolean; message?: string }>(`/ingest/test/${payload.source}`, payload.body ?? {}),
    onSuccess: (result) => {
      setTestOpen(false);
      toast.success(result.duplicate ? 'Test event was detected as a duplicate.' : `Test event accepted (${result.alertId}).`);
      void queryClient.invalidateQueries({ queryKey: ['alerts'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Alerts</h1>
          <p className="page-desc">
            Normalised events from Wazuh, Suricata, Fail2ban and generic webhooks. Each alert is enriched against shared threat
            intelligence before it can open or update an incident.
          </p>
        </div>
        <div className="page-actions">
          {can('test:events') ? (
            <button className="btn" onClick={() => setTestOpen(true)}>
              <FlaskConical size={15} /> Send test event
            </button>
          ) : null}
          <button className="btn btn-ghost" onClick={() => void query.refetch()} disabled={query.isFetching}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <div className="search-box">
              <Search />
              <input
                className="input"
                placeholder="Search rule, asset, event id…"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(1);
                }}
              />
            </div>
            <select
              className="select"
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                setPage(1);
              }}
            >
              <option value="">All severities</option>
              {severities.map((value) => (
                <option key={value} value={value}>
                  {titleCase(value)}
                </option>
              ))}
            </select>
            <select
              className="select"
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(1);
              }}
            >
              <option value="">All statuses</option>
              {statuses.map((value) => (
                <option key={value} value={value}>
                  {titleCase(value)}
                </option>
              ))}
            </select>
            <select
              className="select"
              value={source}
              onChange={(event) => {
                setSource(event.target.value);
                setPage(1);
              }}
            >
              <option value="">All sources</option>
              {['wazuh', 'suricata', 'fail2ban', 'generic'].map((value) => (
                <option key={value} value={value}>
                  {titleCase(value)}
                </option>
              ))}
            </select>
            <div className="segmented">
              {(['false', 'true', 'all'] as const).map((value) => (
                <button
                  key={value}
                  className={test === value ? 'active' : ''}
                  onClick={() => {
                    setTest(value);
                    setPage(1);
                  }}
                >
                  {value === 'all' ? 'All' : value === 'true' ? 'Test' : 'Live'}
                </button>
              ))}
            </div>
          </div>
        </div>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={8} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              title="No alerts match the current filters"
              description={
                test === 'false'
                  ? 'Live alerts will appear here when a configured forwarder posts a signed event. Use “Send test event” to exercise the pipeline.'
                  : 'Adjust the filters or reset the test/live toggle.'
              }
            />
          ) : (
            <table className="data compact">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Asset</th>
                  <th>Source</th>
                  <th>Enrichment</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {query.data?.items.map((alert) => (
                  <tr key={alert._id} className="clickable" onClick={() => navigate(`/alerts/${alert._id}`)}>
                    <td>
                      <SeverityBadge value={alert.severity} />
                    </td>
                    <td className="cell-muted" title={formatDate(alert.timestamp)}>
                      {timeAgo(alert.timestamp)}
                    </td>
                    <td>
                      <div className="cell-strong cell-truncate" style={{ maxWidth: 200 }} title={alert.rule?.description ?? alert.eventId}>
                        {alert.rule?.description ?? alert.eventId}
                      </div>
                      <div className="xsmall dim">
                        {titleCase(alert.eventType)} · {alert.source}
                        {alert.isTest ? ' · test' : ''}
                      </div>
                    </td>
                    <td className="cell-muted">{alert.asset?.hostname ?? '—'}</td>
                    <td className="cell-muted small">{alert.source}</td>
                    <td>
                      {(alert.enrichment?.matches?.length ?? 0) > 0 ? (
                        <span className="badge badge-danger">{alert.enrichment?.matches?.length} IOC</span>
                      ) : (
                        <span className="xsmall dim">no match</span>
                      )}
                    </td>
                    <td>
                      <Badge value={alert.status} />
                    </td>
                    <td>{alert.incidentId ? <ShieldAlert size={14} /> : null}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {query.data ? <Pagination page={page} pageSize={25} total={query.data.total} onPage={setPage} /> : null}
      </Card>

      {testOpen ? (
        <TestEventModal
          busy={testMutation.isPending}
          onClose={() => setTestOpen(false)}
          onSubmit={(source, body) => testMutation.mutate({ source, body })}
        />
      ) : null}
    </div>
  );
}

function TestEventModal({
  onClose,
  onSubmit,
  busy,
}: {
  onClose: () => void;
  onSubmit: (source: string, body: Record<string, unknown> | null) => void;
  busy: boolean;
}) {
  const [source, setSource] = useState('wazuh');
  const [payload, setPayload] = useState('');
  const [error, setError] = useState<string | null>(null);

  const submit = () => {
    setError(null);
    if (payload.trim()) {
      try {
        const parsed = JSON.parse(payload) as Record<string, unknown>;
        onSubmit(source, parsed);
      } catch {
        setError('Payload must be valid JSON, or empty to use the built-in fixture.');
      }
      return;
    }
    onSubmit(source, null);
  };

  return (
    <Modal
      title="Send a synthetic test event"
      subtitle="Flows through the identical normalisation, dedupe and enrichment path as live data. Marked isTest and excluded from live filters."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" onClick={submit} disabled={busy}>
            {busy ? <span className="spinner" /> : <FlaskConical size={15} />} Send test
          </button>
        </>
      }
    >
      <div className="field">
        <label className="field-label">Source format</label>
        <select className="select" value={source} onChange={(event) => setSource(event.target.value)}>
          {['wazuh', 'suricata', 'fail2ban', 'generic'].map((value) => (
            <option key={value} value={value}>
              {titleCase(value)}
            </option>
          ))}
        </select>
      </div>
      <div className="field">
        <label className="field-label">Payload (optional JSON)</label>
        <textarea
          className="textarea"
          style={{ minHeight: 150 }}
          placeholder="Leave empty to use a built-in, realistic fixture for the selected source."
          value={payload}
          onChange={(event) => setPayload(event.target.value)}
          spellCheck={false}
        />
        {error ? <div className="field-error">{error}</div> : null}
      </div>
    </Modal>
  );
}

export function AlertDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'overview' | 'evidence' | 'raw'>('overview');

  const query = useQuery({
    queryKey: ['alert', id],
    queryFn: () => api.get<AlertDetail>(`/alerts/${id}`),
    enabled: Boolean(id),
  });

  const retry = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/retry`),
    onSuccess: () => {
      toast.success('Alert queued for reprocessing.');
      void queryClient.invalidateQueries({ queryKey: ['alert', id] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const alert = query.data;
  if (!alert) return null;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/alerts" className="row small dim" style={{ gap: 6, marginBottom: 6 }}>
            <ArrowLeft size={13} /> Back to alerts
          </Link>
          <h1 className="page-title">{alert.rule?.description ?? 'Alert'}</h1>
          <p className="page-desc">
            {alert.source} · {titleCase(alert.eventType)} · {formatDate(alert.timestamp)}
            {alert.isTest ? ' · synthetic test' : ''}
          </p>
        </div>
        <div className="page-actions">
          <Badge value={alert.status} />
          <SeverityBadge value={alert.severity} />
          {can('alerts:retry') ? (
            <button className="btn" onClick={() => retry.mutate()} disabled={retry.isPending}>
              <RefreshCw size={15} /> Reprocess
            </button>
          ) : null}
        </div>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'evidence', label: 'Evidence & enrichment' },
          { id: 'raw', label: 'Raw payload' },
        ]}
      />

      {tab === 'overview' ? (
        <div className="detail-grid">
          <div className="stack">
            <Card>
              <CardHead title="Alert details" subtitle={alert.eventId} />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Rule', value: alert.rule?.description ?? '—' },
                    { label: 'Rule ID', value: alert.rule?.id ?? '—' },
                    { label: 'Groups', value: alert.rule?.groups?.join(', ') || '—' },
                    { label: 'MITRE IDs', value: alert.rule?.mitre?.ids?.join(', ') || '—' },
                    { label: 'Tactics', value: alert.rule?.mitre?.tactics?.join(', ') || '—' },
                    { label: 'Techniques', value: alert.rule?.mitre?.techniques?.join(', ') || '—' },
                    { label: 'Level', value: alert.level ?? '—' },
                    { label: 'Source', value: alert.source },
                    { label: 'Event type', value: titleCase(alert.eventType) },
                    { label: 'Timestamp', value: formatDate(alert.timestamp) },
                  ]}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="Observables" subtitle="Values considered for threat-intelligence matching" />
              <div className="card-body">
                {(alert.observables?.length ?? 0) === 0 ? (
                  <div className="small dim">No network or file observables were extracted.</div>
                ) : (
                  <table className="data">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Value</th>
                        <th>Field</th>
                      </tr>
                    </thead>
                    <tbody>
                      {alert.observables?.map((observable, index) => (
                        <tr key={`${observable.type}-${index}`}>
                          <td>
                            <Badge value={observable.type} className="badge-neutral" />
                          </td>
                          <td className="cell-mono">{observable.value}</td>
                          <td className="cell-muted small">{observable.field ?? '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </Card>
          </div>

          <div className="stack">
            <Card>
              <CardHead title="Asset" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    {
                      label: 'Host',
                      value: alert.asset?.hostname ? (
                        <Link to={`/assets/${encodeURIComponent(alert.asset.assetId ?? alert.asset.hostname ?? '')}`}>{alert.asset.hostname}</Link>
                      ) : (
                        '—'
                      ),
                    },
                    { label: 'Asset ID', value: alert.asset?.assetId ?? '—' },
                    { label: 'IP', value: alert.asset?.ip ?? '—' },
                    { label: 'Agent', value: alert.asset?.agentId ?? '—' },
                  ]}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="Incident & response" />
              <div className="card-body">
                {alert.incident ? (
                  <div className="stack-sm">
                    <Link to={`/incidents/${alert.incident._id}`} className="cell-strong row" style={{ gap: 8 }}>
                      <ShieldAlert size={14} /> {alert.incident.title}
                    </Link>
                    <div className="row">
                      <Badge value={alert.incident.status} />
                      <Badge value={alert.incident.severity} />
                    </div>
                    <div className="xsmall dim">
                      {(alert.incident.responseActions ?? []).length} response action(s) recorded. Any containment requires a
                      separate human approval and execution.
                    </div>
                  </div>
                ) : (
                  <div className="small dim">This alert did not meet the policy threshold for an incident.</div>
                )}
              </div>
            </Card>

            <Card>
              <CardHead title="Workflow" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Provider', value: alert.workflow?.provider ?? '—' },
                    { label: 'Status', value: alert.workflow?.status ? <Badge value={alert.workflow.status} /> : '—' },
                    { label: 'Execution', value: alert.workflow?.executionId ?? '—' },
                    { label: 'Triggered', value: alert.workflow?.triggeredAt ? formatDate(alert.workflow.triggeredAt) : '—' },
                    { label: 'Last error', value: alert.workflow?.error ?? '—' },
                  ]}
                />
                {alert.workflow?.error ? <div className="alert alert-warning mt-16">{alert.workflow.error}</div> : null}
              </div>
            </Card>

            <Card>
              <CardHead title="Ingestion" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Received', value: alert.ingestion?.receivedAt ? formatDate(alert.ingestion.receivedAt) : formatDate(alert.timestamp) },
                    { label: 'Source IP', value: alert.ingestion?.sourceIp ?? '—' },
                    { label: 'Signature', value: alert.ingestion?.signatureVerified ? <Badge value="verified" /> : <Badge value="unknown" /> },
                    { label: 'Attempts', value: alert.processing?.attempts ?? 0 },
                    { label: 'Last error', value: alert.processing?.lastError ?? '—' },
                  ]}
                />
              </div>
            </Card>
          </div>
        </div>
      ) : null}

      {tab === 'evidence' ? (
        <div className="stack">
          <Card>
            <CardHead title="Threat-intelligence matches" subtitle={alert.enrichment?.checkedAt ? `Checked ${formatDate(alert.enrichment.checkedAt)}` : 'Not yet enriched'} />
            <div className="table-wrap">
              {(alert.enrichment?.matches?.length ?? 0) === 0 ? (
                <EmptyState title="No indicator matched" description="A clean result is not a guarantee of benign activity; it only means no active indicator matched the extracted observables." />
              ) : (
                <table className="data">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Value</th>
                      <th>Source</th>
                      <th>Confidence</th>
                      <th>Tags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alert.enrichment?.matches?.map((match, index) => (
                      <tr key={index}>
                        <td>
                          <Badge value={match.type} />
                        </td>
                        <td className="cell-mono">{match.value}</td>
                        <td className="cell-muted">{match.source}</td>
                        <td className="mono">{match.confidence ?? '—'}</td>
                        <td className="cell-muted small">{match.tags?.join(', ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Card>

          {(alert.enrichment?.externalChecks?.length ?? 0) > 0 ? (
            <Card>
              <CardHead title="External lookups" subtitle="OTX lookups are explicit and rate-limited; results are informational only" />
              <div className="table-wrap">
                <table className="data">
                  <thead>
                    <tr>
                      <th>Provider</th>
                      <th>Indicator</th>
                      <th>Status</th>
                      <th>Summary</th>
                      <th>Checked</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alert.enrichment?.externalChecks?.map((check, index) => (
                      <tr key={index}>
                        <td className="cell-muted">{check.provider}</td>
                        <td className="cell-mono">{check.indicator}</td>
                        <td>
                          <Badge value={check.status} />
                        </td>
                        <td className="cell-muted">{check.summary}</td>
                        <td className="cell-muted small">{check.checkedAt ? formatDate(check.checkedAt) : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          ) : null}

          <Card>
            <CardHead title="Normalised evidence" subtitle="Stored as received; displayed as inert text" />
            <div className="card-body">
              <JsonView value={alert.evidence ?? {}} />
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'raw' ? (
        <Card>
          <CardHead title="Raw event payload" subtitle="Untrusted content — never interpreted as instructions" />
          <div className="card-body">
            <JsonView value={alert.raw ?? {}} />
          </div>
        </Card>
      ) : null}
    </div>
  );
}
