import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, CheckCircle2, Play, Plus, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { IncidentDetail, IncidentRow, Paginated } from '../lib/types';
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
const statuses = ['open', 'investigating', 'contained', 'resolved', 'closed'];

export function IncidentsPage() {
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [pending, setPending] = useState(false);

  const query = useQuery({
    queryKey: ['incidents', { page, severity, status, pending }],
    queryFn: () =>
      api.get<Paginated<IncidentRow>>('/incidents', {
        page,
        pageSize: 25,
        severity: severity || undefined,
        status: status || undefined,
        responsePending: pending ? 'true' : undefined,
        test: 'all',
      }),
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Incidents</h1>
          <p className="page-desc">
            Correlated cases from the reactive workflow. Incident state never changes because an action was submitted — only a
            successful verification (or explicit analyst decision) can close it.
          </p>
        </div>
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <select className="select" value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(1); }}>
              <option value="">All severities</option>
              {severities.map((value) => (
                <option key={value} value={value}>{titleCase(value)}</option>
              ))}
            </select>
            <select className="select" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}>
              <option value="">All statuses</option>
              {statuses.map((value) => (
                <option key={value} value={value}>{titleCase(value)}</option>
              ))}
            </select>
            <label className="row small muted" style={{ gap: 7 }}>
              <input type="checkbox" checked={pending} onChange={(event) => { setPending(event.target.checked); setPage(1); }} />
              Only with approval pending
            </label>
          </div>
        </div>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={8} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              title="No incidents match"
              description="Incidents are opened by the reactive policy when an alert crosses the configured severity threshold and correlation rules."
            />
          ) : (
            <table className="data">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Alerts</th>
                  <th>Response</th>
                  <th>TheHive</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {query.data?.items.map((incident) => (
                  <tr key={incident._id} className="clickable" onClick={() => navigate(`/incidents/${incident._id}`)}>
                    <td><Badge value={incident.status} /></td>
                    <td><SeverityBadge value={incident.severity} /></td>
                    <td>
                      <div className="cell-strong cell-truncate">{incident.title}</div>
                      <div className="xsmall dim">{incident.eventTypes?.join(', ')}</div>
                    </td>
                    <td className="mono">{incident.alertCount ?? 0}</td>
                    <td>
                      {(incident.pendingActions ?? 0) > 0 ? (
                        <span className="badge badge-warning">{incident.pendingActions} pending</span>
                      ) : (
                        <span className="xsmall dim">{(incident.responseActions ?? []).length} total</span>
                      )}
                    </td>
                    <td className="cell-muted small">
                      {incident.thehive?.caseNumber ? `#${incident.thehive.caseNumber}` : 'not synced'}
                    </td>
                    <td className="cell-muted small" title={formatDate(incident.createdAt)}>{timeAgo(incident.createdAt)}</td>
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

export function IncidentDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'overview' | 'timeline' | 'alerts' | 'response'>('overview');
  const [actionOpen, setActionOpen] = useState(false);

  const query = useQuery({
    queryKey: ['incident', id],
    queryFn: () => api.get<IncidentDetail>(`/incidents/${id}`),
    enabled: Boolean(id),
    refetchInterval: 20_000,
  });

  const update = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/incidents/${id}`, body),
    onSuccess: () => {
      toast.success('Incident updated.');
      void queryClient.invalidateQueries({ queryKey: ['incident', id] });
      void queryClient.invalidateQueries({ queryKey: ['incidents'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const actionMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post(`/incidents/${id}/response-actions`, body),
    onSuccess: () => {
      setActionOpen(false);
      toast.success('Response action recorded and awaiting independent approval. Nothing was executed.');
      void queryClient.invalidateQueries({ queryKey: ['incident', id] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const decide = useMutation({
    mutationFn: ({ actionId, decision }: { actionId: string; decision: 'approve' | 'reject' }) =>
      api.post(`/incidents/${id}/response-actions/${actionId}/decision`, { decision }),
    onSuccess: () => {
      toast.success('Decision recorded. Execution remains a separate step.');
      void queryClient.invalidateQueries({ queryKey: ['incident', id] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const execute = useMutation({
    mutationFn: (actionId: string) => api.post(`/incidents/${id}/response-actions/${actionId}/execute`),
    onSuccess: () => {
      toast.success('Action submitted. Verification is still required before the incident can be considered resolved.');
      void queryClient.invalidateQueries({ queryKey: ['incident', id] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const verify = useMutation({
    mutationFn: (actionId: string) => api.post(`/incidents/${id}/response-actions/${actionId}/verify`),
    onSuccess: () => {
      toast.success('Verification recorded.');
      void queryClient.invalidateQueries({ queryKey: ['incident', id] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const incident = query.data;
  if (!incident) return null;
  const actions = incident.responseActions ?? [];

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/incidents" className="row small dim" style={{ gap: 6, marginBottom: 6 }}>
            <ArrowLeft size={13} /> Back to incidents
          </Link>
          <h1 className="page-title">{incident.title}</h1>
          <p className="page-desc">
            {incident.alertCount ?? incident.alerts?.length ?? 0} alerts · opened {formatDate(incident.createdAt)}
            {incident.thehive?.caseId ? ` · TheHive ${incident.thehive.caseId}` : ' · TheHive not linked'}
          </p>
        </div>
        <div className="page-actions">
          <SeverityBadge value={incident.severity} />
          <Badge value={incident.status} />
          {incident.thehive?.url ? (
            <a className="btn btn-sm" href={incident.thehive.url} target="_blank" rel="noreferrer">Open in TheHive</a>
          ) : null}
        </div>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'timeline', label: 'Timeline', count: incident.timeline?.length },
          { id: 'alerts', label: 'Alerts', count: incident.alerts?.length },
          { id: 'response', label: 'Response actions', count: actions.length },
        ]}
      />

      {tab === 'overview' ? (
        <div className="detail-grid">
          <div className="stack">
            <Card>
              <CardHead title="Case summary" />
              <div className="card-body">
                <p className="small" style={{ whiteSpace: 'pre-wrap', color: 'var(--text-muted)' }}>{incident.description || 'No description recorded.'}</p>
                <div className="mt-16">
                  <DefinitionList
                    rows={[
                      { label: 'Incident ID', value: <span className="mono">{incident._id}</span> },
                      { label: 'Status', value: <Badge value={incident.status} /> },
                      { label: 'Severity', value: <SeverityBadge value={incident.severity} /> },
                      { label: 'Event types', value: incident.eventTypes?.map(titleCase).join(', ') || '—' },
                      { label: 'Assigned to', value: incident.assignedTo ?? 'unassigned' },
                      { label: 'Created', value: formatDate(incident.createdAt) },
                      { label: 'Closed', value: incident.closedAt ? formatDate(incident.closedAt) : '—' },
                      { label: 'Test data', value: incident.isTest ? 'Yes — synthetic' : 'No' },
                    ]}
                  />
                </div>
              </div>
            </Card>

            <Card>
              <CardHead title="Affected assets" />
              <div className="table-wrap">
                {(incident.assetDetails?.length ?? 0) === 0 ? (
                  <EmptyState title="No asset linked" description="Asset correlation is based on the agent identity reported by Wazuh." />
                ) : (
                  <table className="data">
                    <thead>
                      <tr><th>Hostname</th><th>IP</th><th>Criticality</th><th>Environment</th><th>Agent</th></tr>
                    </thead>
                    <tbody>
                      {incident.assetDetails?.map((asset, index) => {
                        const row = asset as Record<string, any>;
                        return (
                          <tr key={index}>
                            <td className="cell-strong">{row.hostname}</td>
                            <td className="cell-mono">{row.ip ?? '—'}</td>
                            <td><Badge value={row.criticality} /></td>
                            <td className="cell-muted">{titleCase(row.environment)}</td>
                            <td><Badge value={row.agent?.status} /></td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </Card>
          </div>

          <div className="stack">
            <Card>
              <CardHead title="Update incident" subtitle="Every change is written to the timeline and audit log" />
              <div className="card-body">
                <IncidentUpdateForm
                  initialStatus={incident.status}
                  initialSeverity={incident.severity}
                  disabled={!can('incidents:write') || update.isPending}
                  onSubmit={(body) => update.mutate(body)}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="TheHive case" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Case ID', value: incident.thehive?.caseId ?? '—' },
                    { label: 'Case number', value: incident.thehive?.caseNumber ?? '—' },
                    { label: 'Synced', value: incident.thehive?.syncedAt ? formatDate(incident.thehive.syncedAt) : '—' },
                    { label: 'URL', value: incident.thehive?.url ? <a href={incident.thehive.url} target="_blank" rel="noreferrer">Open case</a> : '—' },
                  ]}
                />
              </div>
            </Card>
          </div>
        </div>
      ) : null}

      {tab === 'timeline' ? (
        <Card>
          <CardHead title="Timeline" subtitle="Chronological record of detection, analysis and human decisions" />
          <div className="card-body">
            {(incident.timeline?.length ?? 0) === 0 ? (
              <EmptyState title="No timeline entries" />
            ) : (
              <div className="timeline">
                {[...(incident.timeline ?? [])].reverse().map((entry, index) => (
                  <div className="timeline-item" key={index}>
                    <div className="row" style={{ gap: 8 }}>
                      <span className="cell-strong small">{titleCase(entry.type)}</span>
                      <span className="xsmall dim">{formatDate(entry.at)}</span>
                    </div>
                    <div className="small muted" style={{ marginTop: 3 }}>{entry.message}</div>
                    <div className="xsmall dim">by {entry.actor ?? 'system'}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>
      ) : null}

      {tab === 'alerts' ? (
        <Card>
          <CardHead title="Correlated alerts" subtitle={`${incident.alerts?.length ?? 0} alerts in this incident`} />
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr><th>Severity</th><th>Time</th><th>Rule</th><th>Asset</th><th>Source</th><th>Status</th></tr>
              </thead>
              <tbody>
                {incident.alerts?.map((alert) => (
                  <tr key={alert._id}>
                    <td><SeverityBadge value={alert.severity} /></td>
                    <td className="cell-muted small">{formatDate(alert.timestamp)}</td>
                    <td><Link to={`/alerts/${alert._id}`} className="cell-strong">{alert.rule?.description ?? alert.eventId}</Link></td>
                    <td className="cell-muted">{alert.asset?.hostname ?? '—'}</td>
                    <td className="cell-muted small">{alert.source}</td>
                    <td><Badge value={alert.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {tab === 'response' ? (
        <div className="stack">
          <div className="alert alert-info">
            <ShieldCheck size={16} />
            <span>
              Containment is deliberately split: <strong>request → independent approval → execution → verification</strong>. The API
              refuses to execute unless the action was approved by a different step and the executor allowlist accepts the target.
            </span>
          </div>

          <Card>
            <CardHead
              title="Response actions"
              subtitle="Wazuh active response or Shuffle webhook"
              actions={
                can('incidents:respond') ? (
                  <button className="btn btn-sm btn-primary" onClick={() => setActionOpen(true)}>
                    <Plus size={14} /> Request action
                  </button>
                ) : null
              }
            />
            <div className="table-wrap">
              {actions.length === 0 ? (
                <EmptyState title="No response actions requested" description="Containment is optional and always explicit." />
              ) : (
                <table className="data">
                  <thead>
                    <tr><th>Type</th><th>Action / target</th><th>Status</th><th>Requested</th><th>Verification</th><th /></tr>
                  </thead>
                  <tbody>
                    {actions.map((action) => (
                      <tr key={action.actionId}>
                        <td className="cell-muted small">{titleCase(action.type)}</td>
                        <td>
                          <div className="cell-strong">{String((action.parameters as Record<string, unknown> | undefined)?.action ?? action.type)}</div>
                          <div className="xsmall dim mono">{action.target ?? '—'}</div>
                        </td>
                        <td>
                          <Badge value={action.status} />
                          {action.status === 'failed' && action.execution?.error ? (
                            <div className="xsmall" style={{ color: 'var(--critical)' }}>{action.execution.error}</div>
                          ) : null}
                        </td>
                        <td className="cell-muted small">{action.requestedAt ? timeAgo(action.requestedAt) : '—'}</td>
                        <td>
                          <Badge value={action.verification?.status ?? 'pending'} />
                          {action.verification?.details ? (
                            <div className="xsmall dim" title={JSON.stringify(action.verification.details)}>
                              details recorded
                            </div>
                          ) : null}
                        </td>
                        <td>
                          <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                            {action.status === 'pending_approval' && can('incidents:respond') ? (
                              <>
                                <button className="btn btn-sm btn-success" onClick={() => decide.mutate({ actionId: action.actionId, decision: 'approve' })}>
                                  <CheckCircle2 size={13} /> Approve
                                </button>
                                <button className="btn btn-sm btn-danger" onClick={() => decide.mutate({ actionId: action.actionId, decision: 'reject' })}>
                                  <XCircle size={13} /> Reject
                                </button>
                              </>
                            ) : null}
                            {action.status === 'approved' && can('remediation:execute') ? (
                              <button
                                className="btn btn-sm"
                                onClick={() => {
                                  if (window.confirm('Execute this approved containment action now? This will contact the target through the restricted adapter.')) {
                                    execute.mutate(action.actionId);
                                  }
                                }}
                              >
                                <Play size={13} /> Execute
                              </button>
                            ) : null}
                            {action.status === 'executed' && can('incidents:write') ? (
                              <button className="btn btn-sm" onClick={() => verify.mutate(action.actionId)}>
                                <ShieldCheck size={13} /> Verify
                              </button>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Card>

          <Card>
            <CardHead title="Execution log" subtitle="Raw adapter output is retained for evidence and never used as proof of resolution" />
            <div className="card-body stack-sm">
              {actions.filter((action) => action.execution).length === 0 ? (
                <div className="small dim">No execution has been attempted.</div>
              ) : (
                actions.filter((action) => action.execution).map((action) => (
                  <div key={action.actionId}>
                    <div className="row-between">
                      <span className="small cell-strong mono">{action.actionId}</span>
                      <Badge value={action.status} />
                    </div>
                    <JsonView value={action.execution} maxHeight={220} />
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      ) : null}

      {actionOpen ? (
        <RequestActionModal
          busy={actionMutation.isPending}
          onClose={() => setActionOpen(false)}
          onSubmit={(body) => actionMutation.mutate(body)}
        />
      ) : null}
    </div>
  );
}

function IncidentUpdateForm({
  initialStatus,
  initialSeverity,
  disabled,
  onSubmit,
}: {
  initialStatus: string;
  initialSeverity: string;
  disabled: boolean;
  onSubmit: (body: Record<string, unknown>) => void;
}) {
  const [status, setStatus] = useState(initialStatus);
  const [severity, setSeverity] = useState(initialSeverity);
  const [comment, setComment] = useState('');

  return (
    <div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Status</label>
          <select className="select" value={status} onChange={(event) => setStatus(event.target.value)} disabled={disabled}>
            {statuses.map((value) => (
              <option key={value} value={value}>{titleCase(value)}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label className="field-label">Severity</label>
          <select className="select" value={severity} onChange={(event) => setSeverity(event.target.value)} disabled={disabled}>
            {severities.map((value) => (
              <option key={value} value={value}>{titleCase(value)}</option>
            ))}
          </select>
        </div>
      </div>
      <div className="field">
        <label className="field-label">Comment</label>
        <textarea className="textarea" value={comment} onChange={(event) => setComment(event.target.value)} placeholder="What was decided and why?" disabled={disabled} />
      </div>
      <button
        className="btn btn-primary"
        disabled={disabled}
        onClick={() => onSubmit({ status, severity, comment: comment || undefined })}
      >
        Save update
      </button>
    </div>
  );
}

function RequestActionModal({
  onClose,
  onSubmit,
  busy,
}: {
  onClose: () => void;
  onSubmit: (body: Record<string, unknown>) => void;
  busy: boolean;
}) {
  const [type, setType] = useState('wazuh_active_response');
  const [action, setAction] = useState('firewall-drop');
  const [target, setTarget] = useState('');
  const [parameters, setParameters] = useState('{}');
  const [error, setError] = useState<string | null>(null);

  const submit = () => {
    setError(null);
    let parsed: Record<string, unknown> = {};
    try {
      parsed = parameters.trim() ? (JSON.parse(parameters) as Record<string, unknown>) : {};
    } catch {
      setError('Parameters must be a JSON object.');
      return;
    }
    onSubmit({ type, action, target: target || undefined, parameters: { ...parsed, action: parsed.action ?? action } });
  };

  return (
    <Modal
      title="Request a response action"
      subtitle="This records the request only. Nothing is executed until a separate approver and executor act."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={submit} disabled={busy}>
            {busy ? <span className="spinner" /> : <AlertTriangle size={15} />} Request action
          </button>
        </>
      }
    >
      <div className="alert alert-warning" style={{ marginBottom: 14 }}>
        <AlertTriangle size={16} />
        <span>Containment can disrupt production. Verify the target and action against the incident evidence first.</span>
      </div>
      <div className="field">
        <label className="field-label">Adapter</label>
        <select className="select" value={type} onChange={(event) => setType(event.target.value)}>
          <option value="wazuh_active_response">Wazuh active response</option>
          <option value="shuffle_webhook">Shuffle webhook</option>
        </select>
      </div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Action</label>
          <input className="input" value={action} onChange={(event) => setAction(event.target.value)} placeholder="firewall-drop" />
        </div>
        <div className="field">
          <label className="field-label">Target</label>
          <input className="input" value={target} onChange={(event) => setTarget(event.target.value)} placeholder="198.51.100.23" />
          <div className="field-help">Must satisfy the executor allowlist at execution time.</div>
        </div>
      </div>
      <div className="field">
        <label className="field-label">Parameters (JSON)</label>
        <textarea className="textarea" value={parameters} onChange={(event) => setParameters(event.target.value)} spellCheck={false} />
        {error ? <div className="field-error">{error}</div> : null}
      </div>
    </Modal>
  );
}
