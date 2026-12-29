import { useDeferredValue, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Download,
  FileText,
  Gavel,
  Play,
  RefreshCw,
  Scale,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  ThumbsDown,
  ThumbsUp,
  XCircle,
  Zap,
} from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type {
  DecisionCortexResult,
  DecisionDetail,
  DecisionDfirResult,
  DecisionIntelResult,
  DecisionInvestigation,
  DecisionReportMeta,
  DecisionReportResponse,
  DecisionResponseAction,
  DecisionRow,
  DecisionSummary,
  DecisionTheHiveResult,
  Paginated,
  ResponseAction,
  Severity,
} from '../lib/types';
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
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

const decisionStatuses = [
  'pending',
  'investigating',
  'block_requested',
  'block_approved',
  'block_executing',
  'block_executed',
  'blocked',
  'block_failed',
  'report_ready',
  'closed',
  'dismissed',
];

const blockProfiles = [
  { seconds: 600, label: '10 minutes · firewall-drop600' },
  { seconds: 1800, label: '30 minutes · firewall-drop1800' },
  { seconds: 3600, label: '1 hour · firewall-drop3600' },
  { seconds: 21600, label: '6 hours · firewall-drop21600' },
  { seconds: 86400, label: '24 hours · firewall-drop86400' },
];

const actionLabels: Record<string, string> = {
  block_ip: 'Block source IP',
  investigate: 'Investigate',
  write_report: 'Write incident report',
  dismiss: 'Dismiss',
};

const severities = ['critical', 'high', 'medium', 'low', 'informational'];

export function DecisionsPage() {
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);

  const summary = useQuery({
    queryKey: ['decision-summary'],
    queryFn: () => api.get<DecisionSummary>('/decisions/summary'),
    refetchInterval: 20_000,
  });

  const list = useQuery({
    queryKey: ['decisions', { page, status, severity, search: deferredSearch }],
    queryFn: () =>
      api.get<Paginated<DecisionRow>>('/decisions', {
        page,
        pageSize: 25,
        status: status || undefined,
        severity: severity || undefined,
        search: deferredSearch || undefined,
      }),
    placeholderData: (previous) => previous,
    refetchInterval: 15_000,
  });

  const countFor = (value: string) => summary.data?.byStatus.find((entry) => entry.status === value)?.count ?? 0;
  const contained = countFor('blocked') + countFor('block_executed');

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Decision Desk</h1>
          <p className="page-desc">
            The human-approval workspace fed by the Shuffle prevention workflow. Every alert that crosses the prevention
            threshold lands here as a decision item: investigate with TheHive, Cortex and Velociraptor, request containment,
            obtain independent approval, execute, verify and write the incident report. Nothing blocks automatically.
          </p>
        </div>
        <div className="page-actions">
          <Badge value="human approval required" className="badge-accent" />
        </div>
      </div>

      <div className="alert alert-info">
        <Scale size={16} />
        <span>
          <strong>Separation of duties.</strong> Analysts and administrators triage and request a firewall-drop; a second
          person must approve it; only an operator or administrator can execute it; verification is a separate, recorded
          step. Requests are never self-approved.
        </span>
      </div>

      <div className="grid grid-4">
        <Stat label="Total decisions" value={summary.data?.total ?? '—'} icon={<Scale size={18} />} />
        <Stat label="Open triage" value={summary.data?.open ?? '—'} tone={(summary.data?.open ?? 0) > 0 ? 'high' : undefined} icon={<ShieldAlert size={18} />} />
        <Stat label="Contained" value={summary.data ? contained : '—'} tone="success" icon={<ShieldCheck size={18} />} />
        <Stat label="Reports generated" value={summary.data?.reports ?? '—'} icon={<FileText size={18} />} />
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <div className="search-box">
              <Search />
              <input
                className="input"
                placeholder="Search decision, event, source IP, host…"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(1);
                }}
              />
            </div>
            <select
              className="select"
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(1);
              }}
            >
              <option value="">All statuses</option>
              {decisionStatuses.map((value) => (
                <option key={value} value={value}>
                  {titleCase(value)}
                </option>
              ))}
            </select>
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
            <button className="btn btn-sm" onClick={() => void list.refetch()} title="Refresh decisions">
              <RefreshCw size={13} /> Refresh
            </button>
          </div>
        </div>
        <div className="table-wrap">
          {list.isLoading ? (
            <LoadingBlock rows={7} />
          ) : list.isError ? (
            <ErrorState message={errorMessage(list.error)} onRetry={() => void list.refetch()} />
          ) : (list.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              title="No decisions match"
              description="Decisions are created only by the Shuffle prevention workflow when a real event crosses the response threshold. Send a qualifying event to populate this queue."
            />
          ) : (
            <table className="data compact">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Decision</th>
                  <th>Source → target</th>
                  <th>Workflow</th>
                  <th>Status · investigation</th>
                  <th>Report</th>
                </tr>
              </thead>
              <tbody>
                {list.data?.items.map((decision) => {
                  const steps = decision.investigation?.steps ?? [];
                  const okSteps = steps.filter((step) => step.status === 'ok').length;
                  return (
                    <tr key={decision._id} className="clickable" onClick={() => navigate(`/decisions/${decision.decisionId}`)}>
                      <td>
                        <SeverityBadge value={decision.severity as Severity} />
                      </td>
                      <td>
                        <div className="cell-strong cell-truncate" style={{ maxWidth: 150 }} title={decision.title}>
                          {decision.title}
                        </div>
                        <div className="xsmall dim mono">{decision.decisionId}</div>
                        <div className="xsmall dim">
                          {titleCase(decision.eventType ?? 'event')}
                          {decision.source ? ` · ${decision.source}` : ''}
                        </div>
                      </td>
                      <td>
                        <span className="mono small">{decision.srcIp ?? '—'}</span>
                        <div className="xsmall dim">
                          → {decision.targetHostname ?? decision.targetIp ?? 'unknown target'}
                          {decision.targetAgentId ? ` · agent ${decision.targetAgentId}` : ''}
                        </div>
                      </td>
                      <td>
                        {decision.workflowStatus ? <Badge value={decision.workflowStatus} /> : <span className="dim">—</span>}
                        {decision.workflowExecutionId ? (
                          <div className="xsmall mono dim" title={decision.workflowExecutionId} style={{ marginTop: 2 }}>
                            {decision.workflowExecutionId.slice(0, 10)}…
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <Badge value={decision.status} />
                        <div className="row" style={{ gap: 6, marginTop: 5 }}>
                          <Badge value={decision.investigation?.status ?? 'idle'} />
                          {steps.length > 0 ? (
                            <span className="xsmall dim">
                              {okSteps}/{steps.length} ok
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          {decision.report?.version ? (
                            <Badge value={`v${decision.report.version}`} className="badge-accent" />
                          ) : (
                            <span className="dim small">no report</span>
                          )}
                        </div>
                        <div className="xsmall dim" style={{ marginTop: 4 }} title={formatDate(decision.createdAt)}>
                          {timeAgo(decision.createdAt)}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
        {list.data ? <Pagination page={page} pageSize={25} total={list.data.total} onPage={setPage} /> : null}
      </Card>
    </div>
  );
}

export function DecisionDetailPage() {
  const { decisionId = '' } = useParams();
  const { can, user } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [durationSeconds, setDurationSeconds] = useState(600);
  const [approvalComment, setApprovalComment] = useState('');
  const [dismissReason, setDismissReason] = useState('');

  const query = useQuery({
    queryKey: ['decision', decisionId],
    queryFn: () => api.get<DecisionDetail>(`/decisions/${decisionId}`),
    enabled: Boolean(decisionId),
    refetchInterval: (current) => {
      const decision = current.state.data as DecisionDetail | undefined;
      if (!decision) return false;
      return decision.investigation?.status === 'running' || decision.status === 'block_executing' ? 3_000 : false;
    },
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['decision', decisionId] });
    void queryClient.invalidateQueries({ queryKey: ['decisions'] });
    void queryClient.invalidateQueries({ queryKey: ['decision-summary'] });
    void queryClient.invalidateQueries({ queryKey: ['decision-report', decisionId] });
  };

  const investigate = useMutation({
    mutationFn: () => api.post<DecisionDetail>(`/decisions/${decisionId}/investigate`),
    onSuccess: () => {
      toast.success('Investigation finished. Each step is shown with its real outcome.');
      refresh();
    },
    onError: (err) => {
      toast.error(errorMessage(err));
      refresh();
    },
  });

  const recheck = useMutation({
    mutationFn: () => api.post<{ status: string }>(`/decisions/${decisionId}/recheck`),
    onSuccess: () => {
      toast.success('Manual re-check recorded on the decision timeline.');
      refresh();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const requestBlock = useMutation({
    mutationFn: (seconds: number) =>
      api.post<{ actionId: string; status: string; message: string }>(`/decisions/${decisionId}/block/request`, {
        durationSeconds: seconds,
      }),
    onSuccess: (result) => {
      toast.success(result.message || 'Block request recorded. An independent approver must approve it before execution.');
      refresh();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const decide = useMutation({
    mutationFn: (input: { decision: 'approve' | 'reject'; comment?: string }) =>
      api.post<{ decision: string; status: string }>(`/decisions/${decisionId}/block/decision`, input),
    onSuccess: (result) => {
      setApprovalComment('');
      toast.success(
        result.decision === 'approve'
          ? 'Block approved. Execution remains a separate operator step.'
          : 'Block request rejected. The decision returned to pending triage.',
      );
      refresh();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const execute = useMutation({
    mutationFn: () => api.post<{ status: string; verification?: { status?: string } }>(`/decisions/${decisionId}/block/execute`),
    onSuccess: (result) => {
      toast.success(`Firewall-drop executed. Telemetry verification: ${result.verification?.status ?? result.status}.`);
      refresh();
    },
    onError: (err) => {
      toast.error(errorMessage(err));
      refresh();
    },
  });

  const verify = useMutation({
    mutationFn: () => api.post<{ status: string; verification?: { status?: string } }>(`/decisions/${decisionId}/block/verify`),
    onSuccess: (result) => {
      toast.success(`Verification outcome: ${result.verification?.status ?? result.status}.`);
      refresh();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const report = useMutation({
    mutationFn: () => api.post<{ title: string; version: number; generatedAt: string }>(`/decisions/${decisionId}/report`),
    onSuccess: (result) => {
      toast.success(`Incident report v${result.version} generated from stored platform evidence.`);
      refresh();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const dismiss = useMutation({
    mutationFn: (reason: string) => api.post<{ status: string }>(`/decisions/${decisionId}/dismiss`, { reason }),
    onSuccess: () => {
      setDismissReason('');
      toast.success('Decision dismissed.');
      refresh();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const decision = query.data;
  if (!decision) return null;

  const status = decision.status;
  const responseAction = decision.responseAction ?? null;
  const incident = decision.incident ?? null;
  const investigation = decision.investigation;
  const blockInFlight = ['block_requested', 'block_approved', 'block_executing'].includes(status);
  const canWrite = can('decisions:write');
  const canRespond = can('incidents:respond');
  const canExecute = can('remediation:execute');
  const isRequester = Boolean(user?.id && responseAction?.requestedBy && user.id === responseAction.requestedBy);
  const canRequestBlock =
    canRespond && !blockInFlight && !['blocked', 'block_executed', 'dismissed'].includes(status) && Boolean(decision.srcIp) && Boolean(decision.targetAgentId);
  const canApprove = canRespond && status === 'block_requested' && !isRequester;
  const canExecuteNow = canExecute && status === 'block_approved';
  const canVerifyNow = canWrite && ['block_executed', 'blocked'].includes(status);
  const canDismissNow = canWrite && !blockInFlight && status !== 'dismissed';
  const earlierActions: ResponseAction[] = (incident?.responseActions ?? []).filter(
    (entry) => entry.actionId !== decision.responseActionId,
  );
  const investigating = investigation?.status === 'running' || investigate.isPending;
  const chosenProfile = blockProfiles.find((profile) => profile.seconds >= durationSeconds) ?? blockProfiles[0];

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/decisions" className="row small dim" style={{ gap: 6, marginBottom: 6 }}>
            <ArrowLeft size={13} /> Back to Decision Desk
          </Link>
          <h1 className="page-title">{decision.title}</h1>
          <p className="page-desc">
            <span className="mono">{decision.decisionId}</span> · {decision.source ?? 'event'} · {titleCase(decision.eventType ?? 'event')} ·
            created {formatDate(decision.createdAt)}
          </p>
        </div>
        <div className="page-actions">
          <SeverityBadge value={decision.severity} />
          <Badge value={decision.status} />
          {decision.workflowStatus ? <Badge value={decision.workflowStatus} /> : null}
          {decision.report?.version ? (
            <a className="btn btn-sm" href={`/api/v1/decisions/${decision.decisionId}/report.md`} download>
              <Download size={13} /> Download report
            </a>
          ) : null}
        </div>
      </div>

      {investigating ? (
        <div className="alert alert-info">
          <span className="spinner" />
          <span>
            Investigation is running: threat intelligence, TheHive, Cortex analyzers and Velociraptor collections. This view will
            refresh automatically when the steps finish.
          </span>
        </div>
      ) : null}

      {!decision.srcIp ? (
        <div className="alert alert-warning">
          <AlertTriangle size={16} />
          <span>
            No source IP was extracted from this event, so firewall-drop containment cannot be requested. Investigation and a
            written report remain available.
          </span>
        </div>
      ) : null}

      <div className="detail-grid">
        <div className="stack">
          <Card>
            <CardHead title="Decision brief" subtitle="Recorded by the prevention workflow when this decision was opened; current state is shown in the status and response sections" />
            <div className="card-body stack">
              <p className="small" style={{ whiteSpace: 'pre-wrap', color: 'var(--text-muted)' }}>
                {decision.summary || 'No summary was recorded for this decision.'}
              </p>
              <DefinitionList
                rows={[
                  { label: 'Decision ID', value: <span className="mono small">{decision.decisionId}</span> },
                  { label: 'Status', value: <Badge value={decision.status} /> },
                  { label: 'Event ID', value: <span className="mono xsmall">{decision.eventId ?? '—'}</span> },
                  {
                    label: 'Rule',
                    value: decision.rule?.description ?? decision.rule?.id ?? '—',
                  },
                  { label: 'Source IP', value: decision.srcIp ? <span className="mono">{decision.srcIp}</span> : 'not identified' },
                  {
                    label: 'Target',
                    value: (
                      <span>
                        {decision.targetHostname ?? 'unknown host'}
                        {decision.targetIp ? ` (${decision.targetIp})` : ''}
                        {decision.targetAgentId ? (
                          <span className="dim"> · Wazuh agent {decision.targetAgentId}</span>
                        ) : (
                          <span className="dim"> · no Wazuh agent</span>
                        )}
                      </span>
                    ),
                  },
                  {
                    label: 'Shuffle workflow',
                    value: (
                      <span className="row" style={{ gap: 6 }}>
                        {decision.workflowStatus ? <Badge value={decision.workflowStatus} /> : <span>—</span>}
                        {decision.workflowExecutionId ? (
                          <span className="mono xsmall dim">{decision.workflowExecutionId}</span>
                        ) : null}
                      </span>
                    ),
                  },
                  {
                    label: 'Linked records',
                    value: (
                      <span className="row" style={{ gap: 10 }}>
                        {decision.alertId ? (
                          <Link className="panel-link small" to={`/alerts/${decision.alertId}`}>
                            Alert record
                          </Link>
                        ) : null}
                        {decision.incidentId ? (
                          <Link className="panel-link small" to={`/incidents/${decision.incidentId}`}>
                            Incident record
                          </Link>
                        ) : null}
                        {incident?.thehive?.caseNumber ? (
                          <span className="small muted">TheHive case #{incident.thehive.caseNumber}</span>
                        ) : null}
                        {!decision.alertId && !decision.incidentId ? <span className="dim">none</span> : null}
                      </span>
                    ),
                  },
                  ...(decision.observables?.length
                    ? [
                        {
                          label: 'Observables',
                          value: (
                            <span className="row" style={{ gap: 6 }}>
                              {decision.observables.map((observable, index) => (
                                <span className="chip" key={index}>
                                  <span className="dim xsmall">{observable.type}</span>
                                  <span className="mono xsmall">{observable.value}</span>
                                </span>
                              ))}
                            </span>
                          ),
                        },
                      ]
                    : []),
                ]}
              />
              {decision.execution?.error ? (
                <div className="alert alert-warning small">
                  <AlertTriangle size={14} />
                  <span>
                    Shuffle workflow recorded an execution error: {decision.execution.error}
                  </span>
                </div>
              ) : null}
            </div>
          </Card>

          <Card>
            <CardHead
              title="Prevention triage checks"
              subtitle="Advisory pre-triage signals evaluated by the prevention workflow — they never trigger an automatic block"
            />
            <div className="card-body">
              {(decision.checks?.length ?? 0) === 0 ? (
                <EmptyState title="No triage checks recorded" description="This decision did not include prevention triage checks." />
              ) : (
                <div className="check-list">
                  {decision.checks?.map((check) => (
                    <div className="check-row" key={check.key}>
                      {check.passed ? (
                        <CheckCircle2 className="check-icon pass" aria-label="passed" />
                      ) : (
                        <XCircle className="check-icon fail" aria-label="not matched" />
                      )}
                      <div className="grow">
                        <div className="row" style={{ gap: 8 }}>
                          <span className="cell-strong small">{check.label}</span>
                          <Badge value={check.passed ? 'pass' : 'no match'} />
                        </div>
                        {check.detail ? <div className="xsmall dim" style={{ marginTop: 2 }}>{check.detail}</div> : null}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>

          <Card>
            <CardHead title="Recommended actions" subtitle="Options presented to the human decision maker" />
            <div className="card-body stack-sm">
              <div className="chip-row">
                {(decision.recommendedActions ?? []).length === 0 ? (
                  <span className="small dim">No recommended actions were recorded.</span>
                ) : (
                  decision.recommendedActions?.map((action) => (
                    <span key={action} className={`chip ${decision.chosenAction === action ? 'active' : ''}`}>
                      {actionLabels[action] ?? titleCase(action)}
                    </span>
                  ))
                )}
              </div>
              <div className="xsmall dim">Chosen action: {decision.chosenAction ? actionLabels[decision.chosenAction] ?? titleCase(decision.chosenAction) : 'not decided yet'}</div>
            </div>
          </Card>

          <Card>
            <CardHead
              title="Investigation"
              subtitle="Threat intel · TheHive case and task · Cortex analyzers · Velociraptor DFIR collections"
            />
            <div className="card-body">
              <InvestigationPanel investigation={investigation} />
            </div>
          </Card>

          <Card>
            <CardHead
              title="Response action & approval chain"
              subtitle="Requested by one person, approved by another, executed by an operator, verified from telemetry"
            />
            <div className="card-body">
              <ResponseActionPanel action={responseAction} earlier={earlierActions} currentStatus={decision.status} />
            </div>
          </Card>

          <Card>
            <CardHead title="Decision timeline" subtitle="Append-only record of every action taken on this decision" />
            <div className="card-body">
              {(decision.timeline?.length ?? 0) === 0 ? (
                <EmptyState title="No timeline entries" description="The timeline is written as decisions and actions are recorded." />
              ) : (
                <div className="timeline">
                  {[...(decision.timeline ?? [])].reverse().map((entry, index) => (
                    <div className="timeline-item" key={index}>
                      <div className="row-between" style={{ gap: 10, alignItems: 'baseline' }}>
                        <span className="small cell-strong">{entry.message}</span>
                        <span className="xsmall dim" style={{ whiteSpace: 'nowrap' }} title={formatDate(entry.at)}>
                          {timeAgo(entry.at)}
                        </span>
                      </div>
                      <div className="xsmall dim" style={{ marginTop: 2 }}>
                        <span className="mono">{entry.type}</span>
                        {entry.actor ? ` · ${entry.actor}` : ''} · {formatDate(entry.at)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>

          {decision.report?.version ? <ReportCard decisionId={decision.decisionId} meta={decision.report} /> : null}
        </div>

        <div className="stack">
          <Card>
            <CardHead title="Human decision controls" subtitle="Each step is permission-gated and audited" />
            <div className="card-body">
              <div className="action-step">
                <div className="action-step-title">
                  <span className="step-num">1</span> Investigate
                </div>
                <button className="btn btn-sm" onClick={() => investigate.mutate()} disabled={!canWrite || investigating}>
                  {investigating ? <span className="spinner" /> : <Play size={13} />}
                  {investigating ? 'Investigation running…' : investigation?.status === 'completed' || investigation?.status === 'failed' ? 'Re-run investigation' : 'Run investigation'}
                </button>
                <div className="xsmall dim mt-8">
                  {canWrite
                    ? 'Enriches local + external intel, opens or updates the TheHive case, runs Cortex analyzers and Velociraptor collections. Partial failures are reported as such.'
                    : 'Requires decisions:write (analyst or administrator).'}
                </div>
              </div>

              <div className="action-step">
                <div className="action-step-title">
                  <span className="step-num">2</span> Request containment
                </div>
                <div className="xsmall muted" style={{ marginBottom: 8 }}>
                  Firewall-drop <span className="mono">{decision.srcIp ?? 'no source IP'}</span> on{' '}
                  <strong>{decision.targetHostname ?? decision.targetIp ?? 'unknown target'}</strong>
                  {decision.targetAgentId ? ` (Wazuh agent ${decision.targetAgentId})` : ' (no agent)'}
                </div>
                <select
                  className="select"
                  value={durationSeconds}
                  onChange={(event) => setDurationSeconds(Number(event.target.value))}
                  disabled={!canRequestBlock}
                  style={{ marginBottom: 8 }}
                >
                  {blockProfiles.map((profile) => (
                    <option key={profile.seconds} value={profile.seconds}>
                      {profile.label}
                    </option>
                  ))}
                </select>
                <button className="btn btn-sm" onClick={() => requestBlock.mutate(chosenProfile.seconds)} disabled={!canRequestBlock || requestBlock.isPending}>
                  {requestBlock.isPending ? <span className="spinner" /> : <ShieldOff size={13} />} Request block
                </button>
                <div className="xsmall dim mt-8">
                  {!canRespond
                    ? 'Requires incidents:respond (analyst or administrator).'
                    : blockInFlight
                      ? 'A block request is already in flight.'
                      : ['blocked', 'block_executed'].includes(status)
                        ? 'Containment was already executed for this decision.'
                        : status === 'dismissed'
                          ? 'This decision was dismissed.'
                          : 'Wazuh active-response profiles are timed (600 s – 24 h) and round the requested duration up to the nearest profile.'}
                </div>
              </div>

              <div className="action-step">
                <div className="action-step-title">
                  <span className="step-num">3</span> Independent approval
                </div>
                {status === 'block_requested' ? (
                  <div className="stack-sm">
                    {isRequester ? (
                      <div className="alert alert-warning small" style={{ padding: '7px 9px' }}>
                        <AlertTriangle size={14} />
                        <span>You requested this block. A second, independent approver must decide it.</span>
                      </div>
                    ) : null}
                    <textarea
                      className="textarea"
                      style={{ minHeight: 64 }}
                      placeholder="Approval or rejection comment (recommended)"
                      value={approvalComment}
                      onChange={(event) => setApprovalComment(event.target.value)}
                      disabled={!canApprove}
                    />
                    <div className="row">
                      <button
                        className="btn btn-sm btn-success"
                        onClick={() => decide.mutate({ decision: 'approve', comment: approvalComment.trim() || undefined })}
                        disabled={!canApprove || decide.isPending}
                      >
                        {decide.isPending ? <span className="spinner" /> : <ThumbsUp size={13} />} Approve
                      </button>
                      <button
                        className="btn btn-sm btn-danger"
                        onClick={() => decide.mutate({ decision: 'reject', comment: approvalComment.trim() || undefined })}
                        disabled={!canApprove || decide.isPending}
                      >
                        <ThumbsDown size={13} /> Reject
                      </button>
                    </div>
                    {!canRespond ? <div className="xsmall dim">Requires incidents:respond (analyst or administrator).</div> : null}
                  </div>
                ) : (
                  <div className="xsmall dim">No block request is awaiting approval.</div>
                )}
              </div>

              <div className="action-step">
                <div className="action-step-title">
                  <span className="step-num">4</span> Execute containment
                </div>
                {status === 'block_approved' ? (
                  <>
                    <button className="btn btn-sm btn-primary" onClick={() => execute.mutate()} disabled={!canExecuteNow || execute.isPending}>
                      {execute.isPending ? <span className="spinner" /> : <Zap size={13} />} Execute firewall-drop
                    </button>
                    <div className="xsmall dim mt-8">
                      {canExecute
                        ? 'Calls Wazuh active-response on the target agent, then immediately verifies telemetry and records the result.'
                        : 'Requires remediation:execute (operator or administrator). Approval and execution are deliberately separate roles.'}
                    </div>
                  </>
                ) : status === 'block_executing' ? (
                  <div className="row small muted" style={{ gap: 8 }}>
                    <span className="spinner" /> Executing firewall-drop on agent {decision.targetAgentId ?? '—'}…
                  </div>
                ) : (
                  <div className="xsmall dim">
                    {['blocked', 'block_executed'].includes(status)
                      ? 'Containment has been executed for this decision.'
                      : 'Available once a block request is approved.'}
                  </div>
                )}
              </div>

              <div className="action-step">
                <div className="action-step-title">
                  <span className="step-num">5</span> Verify containment
                </div>
                {['block_executed', 'blocked'].includes(status) ? (
                  <>
                    <div className="row" style={{ gap: 8, marginBottom: 8 }}>
                      <span className="small muted">Verification:</span>
                      <Badge value={responseAction?.verification?.status ?? 'pending'} />
                    </div>
                    <button className="btn btn-sm" onClick={() => verify.mutate()} disabled={!canVerifyNow || verify.isPending}>
                      {verify.isPending ? <span className="spinner" /> : <RefreshCw size={13} />} Re-verify from telemetry
                    </button>
                    <div className="xsmall dim mt-8">
                      {canWrite
                        ? 'Re-checks Wazuh indexer telemetry for subsequent events from the blocked source since execution. The verification is supporting evidence, not proof of containment.'
                        : 'Requires decisions:write (analyst or administrator).'}
                    </div>
                  </>
                ) : (
                  <div className="xsmall dim">Available after the firewall-drop has been executed.</div>
                )}
              </div>

              <div className="action-step">
                <div className="action-step-title">
                  <span className="step-num">6</span> Incident report
                </div>
                <button className="btn btn-sm" onClick={() => report.mutate()} disabled={!canWrite || report.isPending}>
                  {report.isPending ? <span className="spinner" /> : <FileText size={13} />}
                  {decision.report?.version ? `Regenerate report (v${decision.report.version + 1})` : 'Generate incident report'}
                </button>
                <div className="xsmall dim mt-8">
                  {canWrite
                    ? 'Builds the Markdown report from stored platform evidence: case summary, evidence, triage checks, decision and response, investigation findings, timeline, recommendations and evidence integrity.'
                    : 'Requires decisions:write (analyst or administrator).'}
                </div>
              </div>

              {canDismissNow ? (
                <div className="action-step">
                  <div className="action-step-title">
                    <span className="step-num">
                      <Ban size={11} />
                    </span>
                    Dismiss decision
                  </div>
                  <textarea
                    className="textarea"
                    style={{ minHeight: 56, marginBottom: 8 }}
                    placeholder="Reason for dismissal (required)"
                    value={dismissReason}
                    onChange={(event) => setDismissReason(event.target.value)}
                  />
                  <button
                    className="btn btn-sm btn-ghost"
                    onClick={() => dismiss.mutate(dismissReason.trim())}
                    disabled={dismissReason.trim().length < 3 || dismiss.isPending}
                  >
                    {dismiss.isPending ? <span className="spinner" /> : <Ban size={13} />} Dismiss
                  </button>
                </div>
              ) : null}

              <div className="mt-16">
                <button className="btn btn-sm btn-ghost" onClick={() => recheck.mutate()} disabled={!canWrite || recheck.isPending}>
                  {recheck.isPending ? <span className="spinner" /> : <Gavel size={13} />} Record manual re-check
                </button>
              </div>
            </div>
          </Card>

          <Card>
            <CardHead title="How this workflow works" />
            <div className="card-body small muted stack-sm">
              <div className="row" style={{ gap: 8, alignItems: 'flex-start' }}>
                <ShieldAlert size={15} style={{ flexShrink: 0, marginTop: 2, color: 'var(--accent-2)' }} />
                <span>Shuffle evaluates the event and posts it to Babushka's prevention check. A decision record is created; no action is taken automatically.</span>
              </div>
              <div className="row" style={{ gap: 8, alignItems: 'flex-start' }}>
                <ShieldCheck size={15} style={{ flexShrink: 0, marginTop: 2, color: 'var(--accent-2)' }} />
                <span>The requester cannot approve their own block. Approval and execution require different permissions.</span>
              </div>
              <div className="row" style={{ gap: 8, alignItems: 'flex-start' }}>
                <RefreshCw size={15} style={{ flexShrink: 0, marginTop: 2, color: 'var(--accent-2)' }} />
                <span>After execution, Wazuh telemetry is checked for subsequent events from the source; the caveat is shown with the result.</span>
              </div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

function InvestigationPanel({ investigation }: { investigation?: DecisionInvestigation }) {
  const status = investigation?.status ?? 'idle';
  if (!investigation || status === 'idle') {
    return (
      <EmptyState
        title="No investigation has run"
        description="Run an investigation to enrich threat intelligence, open or update the TheHive case, submit the source IP to Cortex analyzers and trigger Velociraptor DFIR collections."
      />
    );
  }
  const steps = investigation.steps ?? [];
  const okSteps = steps.filter((step) => step.status === 'ok').length;
  return (
    <div className="stack">
      <div className="row-between">
        <div className="row" style={{ gap: 8 }}>
          <Badge value={status} />
          <span className="small dim">
            {okSteps}/{steps.length} steps succeeded
          </span>
        </div>
        <span className="xsmall dim">
          started {formatDate(investigation.startedAt)}
          {investigation.completedAt ? ` · completed ${formatDate(investigation.completedAt)}` : ''}
        </span>
      </div>
      {investigation.error ? (
        <div className="alert alert-danger small">
          <AlertTriangle size={14} />
          <span>{investigation.error}</span>
        </div>
      ) : null}
      {steps.length > 0 ? (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Step</th>
                <th>Outcome</th>
                <th>Detail</th>
                <th>Recorded</th>
              </tr>
            </thead>
            <tbody>
              {steps.map((step, index) => (
                <tr key={index}>
                  <td className="cell-strong">{step.step}</td>
                  <td>
                    <Badge value={step.status} />
                  </td>
                  <td className="cell-muted small cell-wrap">{step.detail ?? '—'}</td>
                  <td className="cell-muted small">{formatDate(step.at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <div className="inv-grid">
        <IntelResultPanel intel={investigation.intel} />
        <TheHiveResultPanel thehive={investigation.thehive} />
        <CortexResultPanel cortex={investigation.cortex} />
        <DfirResultPanel dfir={investigation.dfir} />
      </div>
    </div>
  );
}

function IntelResultPanel({ intel }: { intel?: DecisionIntelResult }) {
  const matches = intel?.localMatches ?? [];
  const external = intel?.externalChecks ?? [];
  const errors = intel?.errors ?? [];
  return (
    <div className="subpanel">
      <div className="subpanel-title">
        <span>Threat intelligence</span>
        <span className="xsmall dim" style={{ textTransform: 'none', letterSpacing: 0 }}>
          {intel?.checkedAt ? formatDate(intel.checkedAt) : '—'}
        </span>
      </div>
      {!intel ? (
        <div className="small dim">No threat-intelligence result was recorded.</div>
      ) : (
        <div className="stack-sm">
          <div className="small">
            <span className="muted">Local indicator matches:</span> <strong>{matches.length}</strong>
          </div>
          {matches.map((match, index) => (
            <div key={index} className="xsmall mono dim">
              {String(match.value ?? match.indicatorId ?? JSON.stringify(match))}
            </div>
          ))}
          <div className="small">
            <span className="muted">External OTX lookups:</span> <strong>{external.length}</strong>
          </div>
          {external.map((check, index) => (
            <div key={index} className="row small" style={{ gap: 6 }}>
              <Badge value={check.status ?? 'unknown'} />
              <span className="cell-muted">
                {check.provider ?? 'external'} · {check.indicator ?? '—'}
                {check.summary ? ` · ${check.summary}` : ''}
              </span>
            </div>
          ))}
          {errors.map((error, index) => (
            <div key={index} className="alert alert-warning small" style={{ padding: '7px 9px' }}>
              <AlertTriangle size={14} />
              <span>{error}</span>
            </div>
          ))}
          {matches.length === 0 && external.length === 0 && errors.length === 0 ? (
            <div className="small dim">No local indicator match and no external lookup was recorded.</div>
          ) : null}
        </div>
      )}
    </div>
  );
}

function TheHiveResultPanel({ thehive }: { thehive?: DecisionTheHiveResult }) {
  return (
    <div className="subpanel">
      <div className="subpanel-title">
        <span>TheHive case management</span>
        <Badge value={thehive?.status ?? 'not_started'} />
      </div>
      {!thehive ? (
        <div className="small dim">Not run.</div>
      ) : thehive.status === 'ok' ? (
        <div className="stack-sm small">
          <div>
            <span className="muted">Case</span> <strong>#{thehive.caseNumber ?? '—'}</strong>{' '}
            <span className="mono xsmall dim">{thehive.caseId}</span>
          </div>
          <div className="muted">{thehive.detail}</div>
          <div className="xsmall dim">checked {formatDate(thehive.checkedAt)}</div>
        </div>
      ) : (
        <div className="alert alert-danger small" style={{ padding: '7px 9px' }}>
          <AlertTriangle size={14} />
          <span>{thehive.error ?? thehive.detail ?? 'TheHive step did not complete.'}</span>
        </div>
      )}
    </div>
  );
}

function CortexResultPanel({ cortex }: { cortex?: DecisionCortexResult }) {
  const analyzers = cortex?.analyzers ?? [];
  return (
    <div className="subpanel">
      <div className="subpanel-title">
        <span>Cortex observable analysis</span>
        <Badge value={cortex?.status ?? 'not_started'} />
      </div>
      {!cortex ? (
        <div className="small dim">Not run.</div>
      ) : (
        <div className="stack-sm">
          {cortex.detail ? <div className="small muted">{cortex.detail}</div> : null}
          {cortex.error ? (
            <div className="alert alert-danger small" style={{ padding: '7px 9px' }}>
              <AlertTriangle size={14} />
              <span>{cortex.error}</span>
            </div>
          ) : null}
          {analyzers.length > 0 ? (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Analyzer</th>
                    <th>Job status</th>
                    <th>Job</th>
                  </tr>
                </thead>
                <tbody>
                  {analyzers.map((analyzer, index) => (
                    <tr key={index}>
                      <td className="cell-strong small">{analyzer.name ?? analyzer.analyzerId ?? '—'}</td>
                      <td>
                        <Badge value={analyzer.status ?? 'unknown'} />
                      </td>
                      <td className="xsmall dim">
                        <span className="mono">{analyzer.jobId ?? '—'}</span>
                        {analyzer.summary ? <div>{analyzer.summary}</div> : null}
                        {analyzer.reportKeys?.length ? <div>reports: {analyzer.reportKeys.join(', ')}</div> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="small dim">No analyzer jobs were submitted.</div>
          )}
          {cortex.status !== 'ok' ? (
            <div className="xsmall dim">
              Failed analyzer jobs are left visible on purpose: an unreachable external analyzer produces no finding rather than a
              fabricated one.
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

function DfirResultPanel({ dfir }: { dfir?: DecisionDfirResult }) {
  const collections = dfir?.collections ?? [];
  return (
    <div className="subpanel">
      <div className="subpanel-title">
        <span>Velociraptor DFIR collection</span>
        <Badge value={dfir?.status ?? 'not_started'} />
      </div>
      {!dfir ? (
        <div className="small dim">Not run.</div>
      ) : (
        <div className="stack-sm">
          {dfir.detail ? <div className="small muted">{dfir.detail}</div> : null}
          {dfir.error ? (
            <div className="alert alert-danger small" style={{ padding: '7px 9px' }}>
              <AlertTriangle size={14} />
              <span>{dfir.error}</span>
            </div>
          ) : null}
          {dfir.hostname || dfir.clientId ? (
            <div className="xsmall dim">
              Endpoint {dfir.hostname ?? 'unknown'} · <span className="mono">{dfir.clientId ?? '—'}</span>
            </div>
          ) : null}
          {collections.length > 0 ? (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Artifact</th>
                    <th>Flow</th>
                    <th>State</th>
                    <th>Rows</th>
                  </tr>
                </thead>
                <tbody>
                  {collections.map((collection, index) => (
                    <tr key={collection.id ?? index}>
                      <td className="cell-strong small">
                        <span className="mono">{collection.artifact ?? '—'}</span>
                        {collection.error ? <div className="xsmall" style={{ color: 'var(--critical)' }}>{collection.error}</div> : null}
                      </td>
                      <td className="xsmall dim mono">{collection.flowId ?? collection.id ?? '—'}</td>
                      <td>
                        <Badge value={collection.state ?? 'unknown'} />
                      </td>
                      <td className="mono small">{collection.rowCount ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="small dim">No Velociraptor collections were started.</div>
          )}
        </div>
      )}
    </div>
  );
}

function ResponseActionPanel({
  action,
  earlier,
  currentStatus,
}: {
  action: DecisionResponseAction | null;
  earlier: ResponseAction[];
  currentStatus: string;
}) {
  if (!action) {
    return (
      <div className="stack">
        <EmptyState
          title="No response action has been requested"
          description="Containment starts with a block request from an analyst or administrator. It must then be approved by a different person and executed by an operator or administrator."
        />
        {earlier.length > 0 ? <EarlierAttempts actions={earlier} /> : null}
      </div>
    );
  }
  const params = action.parameters ?? {};
  const verification = action.verification;
  const details = (verification?.details ?? {}) as Record<string, unknown>;
  const executionResult = (action.execution?.result ?? {}) as { affected_items?: unknown; total_affected_items?: number };
  const durationSeconds = Number(params.durationSeconds ?? 0);
  const requestedDuration = Number(params.requestedDurationSeconds ?? durationSeconds);

  return (
    <div className="stack">
      <div className="row" style={{ gap: 8 }}>
        <Badge value={action.status} />
        <span className="mono xsmall dim">{action.actionId}</span>
        {action.type ? <span className="xsmall dim">· {action.type}</span> : null}
      </div>
      <DefinitionList
        rows={[
          { label: 'Target', value: action.target ?? '—' },
          {
            label: 'Command',
            value: (
              <span>
                <span className="mono">{String(params.command ?? params.action ?? '—')}</span>
                {durationSeconds ? (
                  <span className="dim">
                    {' '}
                    · {durationSeconds} s ({Math.round(durationSeconds / 60)} min)
                    {requestedDuration && requestedDuration !== durationSeconds ? ` · requested ${requestedDuration} s` : ''}
                  </span>
                ) : null}
              </span>
            ),
          },
          { label: 'Wazuh agent', value: <span className="mono">{String(params.agentId ?? '—')}</span> },
          {
            label: 'Arguments',
            value: <span className="mono">{Array.isArray(params.arguments) ? params.arguments.join(', ') : '—'}</span>,
          },
          { label: 'Policy', value: action.policy ?? 'manual-request' },
          { label: 'Requested at', value: formatDate(action.requestedAt) },
          { label: 'Requested by', value: <span className="mono xsmall">{action.requestedBy ?? '—'}</span> },
          {
            label: 'Approval',
            value: action.approval?.approvedAt ? (
              <span>
                <Badge value="approved" />{' '}
                <span className="dim small">
                  {formatDate(action.approval.approvedAt)} · <span className="mono xsmall">{action.approval.approvedBy ?? '—'}</span>
                </span>
                {action.approval.comment ? <div className="small muted" style={{ marginTop: 4 }}>“{action.approval.comment}”</div> : null}
              </span>
            ) : (
              <span className="dim">Awaiting decision</span>
            ),
          },
          { label: 'Executed at', value: action.executedAt ? formatDate(action.executedAt) : '—' },
          {
            label: 'Execution',
            value: action.execution?.adapter ? (
              <span>
                <span className="mono small">{action.execution.adapter}</span>
                {action.execution.durationMs ? <span className="dim"> · {action.execution.durationMs} ms</span> : null}
                {executionResult.affected_items ? (
                  <div className="xsmall dim">
                    affected: {Array.isArray(executionResult.affected_items) ? executionResult.affected_items.join(', ') : String(executionResult.affected_items)}
                    {typeof executionResult.total_affected_items === 'number' ? ` (${executionResult.total_affected_items} agent)` : ''}
                  </div>
                ) : null}
                {action.execution.error ? (
                  <div className="xsmall" style={{ color: 'var(--critical)' }}>
                    {action.execution.error}
                  </div>
                ) : null}
              </span>
            ) : (
              <span className="dim">{action.execution?.error ?? 'not executed yet'}</span>
            ),
          },
          {
            label: 'Verification',
            value: verification?.status ? (
              <span>
                <Badge value={verification.status} />{' '}
                {verification.method ? <span className="xsmall dim">{verification.method}</span> : null}
                {verification.checkedAt ? <div className="xsmall dim">checked {formatDate(verification.checkedAt)}</div> : null}
                {typeof details.subsequentEvents === 'number' ? (
                  <div className="small muted" style={{ marginTop: 4 }}>
                    {details.subsequentEvents} subsequent event(s) from {String(details.targetIp ?? params.arguments ?? 'source')} since execution.
                  </div>
                ) : null}
                {typeof details.caveat === 'string' ? <div className="xsmall dim" style={{ marginTop: 4 }}>{details.caveat}</div> : null}
              </span>
            ) : (
              <span className="dim">Not verified yet</span>
            ),
          },
        ]}
      />
      {currentStatus === 'block_failed' ? (
        <div className="alert alert-danger small">
          <AlertTriangle size={14} />
          <span>The last execution attempt failed. The failure is kept on the timeline and in earlier attempts below; a new request can be made once the cause is fixed.</span>
        </div>
      ) : null}
      {earlier.length > 0 ? <EarlierAttempts actions={earlier} /> : null}
    </div>
  );
}

function EarlierAttempts({ actions }: { actions: ResponseAction[] }) {
  return (
    <div>
      <div className="field-label" style={{ marginTop: 8 }}>
        Earlier response-action attempts on this incident
      </div>
      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr>
              <th>Action</th>
              <th>Command</th>
              <th>Status</th>
              <th>Requested</th>
              <th>Outcome</th>
            </tr>
          </thead>
          <tbody>
            {actions.map((entry) => {
              const command = String((entry.parameters as Record<string, unknown> | undefined)?.command ?? '—');
              const error = entry.execution?.error ?? entry.verification?.status;
              return (
                <tr key={entry.actionId}>
                  <td className="mono xsmall">{entry.actionId}</td>
                  <td className="mono xsmall">{command}</td>
                  <td>
                    <Badge value={entry.status} />
                  </td>
                  <td className="cell-muted small">{formatDate(entry.requestedAt)}</td>
                  <td className="cell-muted small cell-wrap">{error ?? '—'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ReportCard({ decisionId, meta }: { decisionId: string; meta?: DecisionReportMeta }) {
  const query = useQuery({
    queryKey: ['decision-report', decisionId, meta?.version],
    queryFn: () => api.get<DecisionReportResponse>(`/decisions/${decisionId}/report`),
    enabled: Boolean(decisionId && meta?.version),
  });

  return (
    <Card>
      <CardHead
        title="Incident report"
        subtitle={
          <>
            Version {meta?.version ?? '—'} · generated {formatDate(meta?.generatedAt)}
            {meta?.generatedBy ? ` by ${meta.generatedBy}` : ''}
            {meta?.length ? ` · ${meta.length.toLocaleString()} characters` : ''}
          </>
        }
        actions={
          <a className="btn btn-sm" href={`/api/v1/decisions/${decisionId}/report.md`} download>
            <Download size={13} /> Download Markdown
          </a>
        }
      />
      <div className="card-body">
        {query.isLoading ? (
          <LoadingBlock rows={6} />
        ) : query.isError ? (
          <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
        ) : query.data ? (
          <pre className="report-md">{query.data.markdown}</pre>
        ) : null}
      </div>
    </Card>
  );
}
