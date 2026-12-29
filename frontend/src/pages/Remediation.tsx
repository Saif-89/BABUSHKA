import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, CheckCircle2, FileCode2, Plus, Play, RefreshCw, ShieldCheck, Terminal, XCircle } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { RemediationExecution, RemediationProposal } from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  CopyButton,
  DefinitionList,
  EmptyState,
  ErrorState,
  JsonView,
  LoadingBlock,
  Modal,
  SeverityBadge,
  Stat,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface ProposalStats {
  byStatus: Array<{ status: string; count: number }>;
  awaitingApproval: number;
  executions: number;
  verifiedResolved: number;
  failedVerification: number;
  executionEnabled: boolean;
  allowlist: string[];
}

const proposalStatuses = [
  'draft',
  'validation_failed',
  'pending_approval',
  'approved',
  'modification_requested',
  'deferred',
  'accepted_risk',
  'rejected',
  'executing',
  'execution_failed',
  'verification_required',
  'verified_resolved',
  'reopened',
  'cancelled',
];

export function RemediationPage() {
  const navigate = useNavigate();
  const { can } = useAuth();
  const [tab, setTab] = useState<'proposals' | 'executions'>('proposals');
  const [status, setStatus] = useState('pending_approval');
  const [newOpen, setNewOpen] = useState(false);

  const stats = useQuery({
    queryKey: ['remediation-stats'],
    queryFn: () => api.get<ProposalStats>('/remediation/stats'),
    refetchInterval: 30_000,
  });

  const proposals = useQuery({
    queryKey: ['remediation-proposals', status],
    queryFn: () => api.get<{ items: RemediationProposal[] }>('/remediation/proposals', { status: status || undefined, limit: 100 }),
    refetchInterval: 30_000,
  });

  const executions = useQuery({
    queryKey: ['remediation-executions'],
    queryFn: () => api.get<{ items: RemediationExecution[] }>('/remediation/executions', { limit: 50 }),
    enabled: tab === 'executions',
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Remediation Center</h1>
          <p className="page-desc">
            Proposals, independent approval, guarded execution and post-execution verification. Approval and execution are
            distinct permissions; nothing runs from this screen without both.
          </p>
        </div>
        <div className="page-actions">
          {can('remediation:propose') ? (
            <button className="btn btn-primary" onClick={() => setNewOpen(true)}>
              <Plus size={15} /> New proposal
            </button>
          ) : null}
        </div>
      </div>

      {!stats.data?.executionEnabled ? (
        <div className="alert alert-warning">
          <Terminal size={16} />
          <span>
            <strong>Execution is disabled by configuration.</strong> Proposals can still be drafted, validated and approved, but
            the executor will refuse to run anything until <code>BABUSHKA_REMEDIATION_ENABLED=true</code> and the target allowlist
            are configured. This is the safe default.
          </span>
        </div>
      ) : null}

      <div className="grid grid-4">
        <Stat label="Awaiting approval" value={stats.data?.awaitingApproval ?? '—'} tone={(stats.data?.awaitingApproval ?? 0) > 0 ? 'high' : undefined} />
        <Stat label="Executions" value={stats.data?.executions ?? '—'} />
        <Stat label="Verified resolved" value={stats.data?.verifiedResolved ?? '—'} tone="success" />
        <Stat label="Verification failed" value={stats.data?.failedVerification ?? '—'} tone={(stats.data?.failedVerification ?? 0) > 0 ? 'critical' : undefined} />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'proposals', label: 'Proposals' },
          { id: 'executions', label: 'Execution ledger', count: stats.data?.executions },
        ]}
      />

      {tab === 'proposals' ? (
        <Card>
          <div className="card-body">
            <div className="row-between">
              <div className="filter-bar">
                <select className="select" value={status} onChange={(event) => setStatus(event.target.value)}>
                  <option value="">All statuses</option>
                  {proposalStatuses.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
                </select>
              </div>
              <span className="xsmall dim">Allowlist: {stats.data?.allowlist.length ? stats.data.allowlist.join(', ') : 'not configured'}</span>
            </div>
          </div>
          <div className="table-wrap">
            {proposals.isLoading ? (
              <LoadingBlock rows={7} />
            ) : proposals.isError ? (
              <ErrorState message={errorMessage(proposals.error)} onRetry={() => void proposals.refetch()} />
            ) : (proposals.data?.items.length ?? 0) === 0 ? (
              <EmptyState
                title="No proposals in this state"
                description="Create a manual proposal, or generate a draft from a finding. AI drafts are never executable until validated and approved."
              />
            ) : (
              <table className="data">
                <thead><tr><th>Proposal</th><th>Asset</th><th>Risk</th><th>Validation</th><th>Status</th><th>Verification</th><th>Created</th></tr></thead>
                <tbody>
                  {proposals.data?.items.map((proposal) => (
                    <tr key={proposal._id} className="clickable" onClick={() => navigate(`/remediation/${proposal._id}`)}>
                      <td>
                        <div className="cell-strong cell-truncate">{proposal.title}</div>
                        <div className="xsmall dim mono">{proposal.proposalId}</div>
                      </td>
                      <td className="cell-muted small">{proposal.assetHostname ?? proposal.assetId}</td>
                      <td><Badge value={proposal.riskLevel} /></td>
                      <td><Badge value={proposal.validation?.status} /></td>
                      <td><Badge value={proposal.status} /></td>
                      <td><Badge value={proposal.verification?.status ?? 'not_started'} /></td>
                      <td className="cell-muted small" title={formatDate(proposal.createdAt)}>{timeAgo(proposal.createdAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      ) : null}

      {tab === 'executions' ? (
        <Card>
          <div className="table-wrap">
            {executions.isLoading ? (
              <LoadingBlock rows={6} />
            ) : executions.isError ? (
              <ErrorState message={errorMessage(executions.error)} onRetry={() => void executions.refetch()} />
            ) : (executions.data?.items.length ?? 0) === 0 ? (
              <EmptyState title="No execution attempts" description="An execution record is created only when an approved proposal is deliberately executed." />
            ) : (
              <table className="data">
                <thead><tr><th>Execution</th><th>Adapter</th><th>Status</th><th>Exit</th><th>Started</th><th>Duration</th><th>Verification</th></tr></thead>
                <tbody>
                  {executions.data?.items.map((execution) => (
                    <tr key={execution._id}>
                      <td className="cell-mono xsmall">{execution.executionId}</td>
                      <td className="cell-muted small">{execution.adapter}</td>
                      <td><Badge value={execution.status} /></td>
                      <td className="mono small">{execution.exitCode ?? '—'}</td>
                      <td className="cell-muted small">{timeAgo(execution.startedAt)}</td>
                      <td className="cell-muted small">{execution.durationMs ? `${execution.durationMs} ms` : '—'}</td>
                      <td><Badge value={execution.verification?.status ?? 'pending'} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      ) : null}

      {newOpen ? <NewProposalModal onClose={() => setNewOpen(false)} /> : null}
    </div>
  );
}

function NewProposalModal({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const navigate = useNavigate();
  const [findingId, setFindingId] = useState('');
  const [title, setTitle] = useState('');
  const [summary, setSummary] = useState('');
  const [language, setLanguage] = useState('bash');
  const [content, setContent] = useState('');
  const [riskLevel, setRiskLevel] = useState('medium');
  const [purpose, setPurpose] = useState('');
  const [rollback, setRollback] = useState('');

  const mutation = useMutation({
    mutationFn: () =>
      api.post<{ proposalId: string }>('/remediation/proposals', {
        findingId,
        title,
        summary,
        language,
        content,
        riskLevel,
        purpose: purpose || undefined,
        rollbackSteps: rollback
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean),
      }),
    onSuccess: (result) => {
      toast.success('Proposal created. It must pass independent validation before it can be approved.');
      onClose();
      navigate(`/remediation/${result.proposalId}`);
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const valid = findingId.trim().length > 0 && title.trim().length >= 5 && summary.trim().length >= 10 && content.trim().length >= 10;

  return (
    <Modal
      wide
      title="Create a remediation proposal"
      subtitle="A human-authored script. Independent validators still run before approval is possible."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={() => mutation.mutate()} disabled={!valid || mutation.isPending}>
            {mutation.isPending ? <span className="spinner" /> : <FileCode2 size={15} />} Create proposal
          </button>
        </>
      }
    >
      <div className="alert alert-warning" style={{ marginBottom: 14 }}>
        <AlertTriangle size={16} />
        <span>Never paste untrusted text from an alert or AI output directly into a script. Review every line before submitting.</span>
      </div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Finding database ID</label>
          <input className="input" value={findingId} onChange={(event) => setFindingId(event.target.value)} placeholder="Mongo ObjectId from the finding URL" />
        </div>
        <div className="field">
          <label className="field-label">Risk level</label>
          <select className="select" value={riskLevel} onChange={(event) => setRiskLevel(event.target.value)}>
            {['low', 'medium', 'high', 'critical'].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
          </select>
        </div>
      </div>
      <div className="field">
        <label className="field-label">Title</label>
        <input className="input" value={title} onChange={(event) => setTitle(event.target.value)} />
      </div>
      <div className="field">
        <label className="field-label">Summary</label>
        <textarea className="textarea" value={summary} onChange={(event) => setSummary(event.target.value)} />
      </div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Language</label>
          <select className="select" value={language} onChange={(event) => setLanguage(event.target.value)}>
            {['bash', 'ansible', 'config'].map((value) => <option key={value} value={value}>{value}</option>)}
          </select>
        </div>
        <div className="field">
          <label className="field-label">Purpose</label>
          <input className="input" value={purpose} onChange={(event) => setPurpose(event.target.value)} />
        </div>
      </div>
      <div className="field">
        <label className="field-label">Script / configuration</label>
        <textarea className="textarea" style={{ minHeight: 180 }} value={content} onChange={(event) => setContent(event.target.value)} spellCheck={false} />
      </div>
      <div className="field">
        <label className="field-label">Rollback steps (one per line)</label>
        <textarea className="textarea" value={rollback} onChange={(event) => setRollback(event.target.value)} />
      </div>
    </Modal>
  );
}

export function RemediationDetailPage() {
  const { proposalId = '' } = useParams();
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'script' | 'validation' | 'decisions' | 'executions'>('script');
  const [decisionOpen, setDecisionOpen] = useState(false);
  const [executeOpen, setExecuteOpen] = useState(false);

  const query = useQuery({
    queryKey: ['remediation', proposalId],
    queryFn: () => api.get<RemediationProposal>(`/remediation/proposals/${proposalId}`),
    enabled: Boolean(proposalId),
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['remediation', proposalId] });
    void queryClient.invalidateQueries({ queryKey: ['remediation-proposals'] });
    void queryClient.invalidateQueries({ queryKey: ['remediation-stats'] });
    void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
  };

  const revalidate = useMutation({
    mutationFn: () => api.post(`/remediation/proposals/${proposalId}/revalidate`),
    onSuccess: () => { toast.success('Script re-validated with the frozen content hash.'); invalidate(); },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const verify = useMutation({
    mutationFn: () => api.post<{ verified: boolean; message?: string }>(`/remediation/proposals/${proposalId}/verify`),
    onSuccess: (result) => {
      toast.success(result.message ?? 'Verification recorded.');
      invalidate();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const proposal = query.data;
  if (!proposal) return null;
  const script = proposal.script;
  const executions = proposal.executions ?? [];

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/remediation" className="row small dim" style={{ gap: 6, marginBottom: 6 }}>
            <ArrowLeft size={13} /> Back to Remediation Center
          </Link>
          <h1 className="page-title">{proposal.title}</h1>
          <p className="page-desc">
            {proposal.assetHostname ?? proposal.assetId} · {proposal.targetHost} · created {formatDate(proposal.createdAt)}
          </p>
        </div>
        <div className="page-actions">
          <Badge value={proposal.status} />
          <Badge value={proposal.riskLevel} />
          {can('remediation:propose') ? (
            <button className="btn" onClick={() => revalidate.mutate()} disabled={revalidate.isPending}>
              {revalidate.isPending ? <span className="spinner" /> : <RefreshCw size={15} />} Re-validate
            </button>
          ) : null}
        </div>
      </div>

      {proposal.validation?.status === 'failed' ? (
        <div className="alert alert-danger">
          <XCircle size={16} />
          <span><strong>Validation failed.</strong> Approval is blocked until the script is corrected and re-validated. Blocking issues: {(proposal.validation.blockingIssues ?? []).join('; ') || 'see validation tab'}.</span>
        </div>
      ) : null}
      {proposal.validation?.status === 'unverifiable' ? (
        <div className="alert alert-warning">
          <AlertTriangle size={16} />
          <span>
            <strong>Validation could not be completed independently.</strong> Execution is blocked unless the platform is
            explicitly configured to allow unvalidated scripts — which is strongly discouraged.
          </span>
        </div>
      ) : null}

      <div className="detail-grid">
        <div className="stack">
          <Tabs
            active={tab}
            onChange={setTab}
            tabs={[
              { id: 'script', label: 'Script' },
              { id: 'validation', label: 'Validation', count: proposal.validation?.checks?.length },
              { id: 'decisions', label: 'Decisions', count: proposal.decisions?.length },
              { id: 'executions', label: 'Executions', count: executions.length },
            ]}
          />

          {tab === 'script' ? (
            <>
              <Card>
                <CardHead
                  title="Remediation script"
                  subtitle={`${script.language} · frozen hash at approval`}
                  actions={<CopyButton text={script.content} label="Copy script" />}
                />
                <div className="card-body">
                  <pre className="code-block" style={{ maxHeight: 460 }}>{script.content}</pre>
                  <div className="row-between mt-16">
                    <span className="xsmall dim">SHA-256</span>
                    <span className="mono xsmall">{script.hash}</span>
                  </div>
                </div>
              </Card>

              <Card>
                <CardHead title="Operator notes" subtitle={proposal.summary ?? undefined} />
                <div className="card-body">
                  <DefinitionList
                    rows={[
                      { label: 'Purpose', value: script.purpose ?? '—' },
                      { label: 'Target OS', value: script.targetOs ?? '—' },
                      { label: 'Privileges', value: script.requiredPrivileges ?? '—' },
                      { label: 'Preconditions', value: (script.preconditions ?? []).join('; ') || '—' },
                      { label: 'Expected changes', value: (script.expectedChanges ?? []).join('; ') || '—' },
                      { label: 'Risks', value: (script.risks ?? []).join('; ') || '—' },
                      { label: 'Validation steps', value: (script.validationSteps ?? []).join('; ') || '—' },
                      { label: 'Rollback', value: (script.rollbackSteps ?? []).join('; ') || '—' },
                    ]}
                  />
                </div>
              </Card>
            </>
          ) : null}

          {tab === 'validation' ? (
            <Card>
              <CardHead
                title="Independent validation"
                subtitle={proposal.validation?.checkedAt ? `Checked ${formatDate(proposal.validation.checkedAt)} · validator ${proposal.validation.validatorVersion ?? 'n/a'}` : 'Not yet validated'}
                actions={<Badge value={proposal.validation?.status ?? 'pending'} />}
              />
              <div className="card-body">
                {(proposal.validation?.checks?.length ?? 0) === 0 ? (
                  <EmptyState title="No validation checks recorded" description="Re-validate to run shellcheck/bash -n and the destructive-pattern scanner." />
                ) : (
                  <table className="data">
                    <thead><tr><th>Check</th><th>Severity</th><th>Result</th><th>Detail</th></tr></thead>
                    <tbody>
                      {proposal.validation?.checks?.map((check, index) => (
                        <tr key={index}>
                          <td className="cell-strong small">{check.name ?? check.id}</td>
                          <td><Badge value={check.severity} /></td>
                          <td><Badge value={check.passed ? 'verified' : 'failed'} /></td>
                          <td className="cell-muted small">{check.detail ?? '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {(proposal.validation?.blockingIssues?.length ?? 0) > 0 ? (
                  <div className="alert alert-danger mt-16">
                    <XCircle size={16} />
                    <span>{(proposal.validation.blockingIssues ?? []).join('; ')}</span>
                  </div>
                ) : null}
              </div>
            </Card>
          ) : null}

          {tab === 'decisions' ? (
            <Card>
              <CardHead title="Approval history" subtitle="Each decision records the script hash that was reviewed" />
              <div className="card-body">
                {(proposal.decisions?.length ?? 0) === 0 ? (
                  <EmptyState title="No decisions yet" description="A human approver must explicitly review the frozen script." />
                ) : (
                  <div className="timeline">
                    {proposal.decisions?.map((decision, index) => (
                      <div className="timeline-item" key={index}>
                        <div className="row" style={{ gap: 8 }}>
                          <Badge value={decision.decision} />
                          <span className="xsmall dim">{formatDate(decision.at)}</span>
                        </div>
                        <div className="small muted" style={{ marginTop: 4 }}>{decision.comment || 'No comment.'}</div>
                        <div className="xsmall dim">by {decision.byEmail ?? 'unknown'} {decision.scriptHash ? `· hash ${decision.scriptHash.slice(0, 12)}…` : ''}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </Card>
          ) : null}

          {tab === 'executions' ? (
            <div className="stack">
              {executions.length === 0 ? (
                <Card><EmptyState title="No executions" description="Execution remains a separate, explicitly confirmed action." /></Card>
              ) : (
                executions.map((execution) => (
                  <Card key={execution._id}>
                    <CardHead
                      title={<span className="mono small">{execution.executionId}</span>}
                      subtitle={`${execution.adapter} · ${execution.targetHost ?? ''} · ${formatDate(execution.startedAt)}`}
                      actions={<Badge value={execution.status} />}
                    />
                    <div className="card-body">
                      <div className="row" style={{ marginBottom: 10 }}>
                        <span className="xsmall dim">exit code</span>
                        <span className="mono">{execution.exitCode ?? '—'}</span>
                        <span className="xsmall dim">· verification</span>
                        <Badge value={execution.verification?.status ?? 'pending'} />
                      </div>
                      {execution.stdout ? (
                        <div>
                          <div className="field-label">stdout</div>
                          <pre className="code-block" style={{ maxHeight: 200 }}>{execution.stdout}</pre>
                        </div>
                      ) : null}
                      {execution.stderr ? (
                        <div className="mt-8">
                          <div className="field-label">stderr</div>
                          <pre className="code-block" style={{ maxHeight: 200 }}>{execution.stderr}</pre>
                        </div>
                      ) : null}
                      {execution.error ? <div className="alert alert-danger mt-8">{execution.error}</div> : null}
                      {execution.verification?.details ? <JsonView value={execution.verification.details} maxHeight={200} /> : null}
                    </div>
                  </Card>
                ))
              )}
            </div>
          ) : null}
        </div>

        <div className="stack">
          <Card>
            <CardHead title="Approval" subtitle="A decision never executes anything" />
            <div className="card-body stack-sm">
              <DefinitionList
                rows={[
                  { label: 'Status', value: <Badge value={proposal.status} /> },
                  { label: 'Validation', value: <Badge value={proposal.validation?.status ?? 'pending'} /> },
                  { label: 'Approved', value: proposal.approvedAt ? formatDate(proposal.approvedAt) : '—' },
                  { label: 'Approved hash', value: <span className="mono xsmall">{proposal.approvedScriptHash?.slice(0, 20) ?? '—'}</span> },
                ]}
              />
              {can('remediation:approve') ? (
                <button
                  className="btn btn-primary"
                  disabled={['executing', 'verified_resolved', 'cancelled'].includes(proposal.status)}
                  onClick={() => setDecisionOpen(true)}
                >
                  <ShieldCheck size={15} /> Record decision
                </button>
              ) : (
                <div className="xsmall dim">Your role cannot approve remediation.</div>
              )}
            </div>
          </Card>

          <Card>
            <CardHead title="Execution" subtitle="Requires the separate execute permission and hash confirmation" />
            <div className="card-body stack-sm">
              <DefinitionList
                rows={[
                  { label: 'Script hash', value: <span className="mono xsmall">{script.hash.slice(0, 16)}…</span> },
                  { label: 'Status', value: <Badge value={proposal.status} /> },
                  { label: 'Verification', value: <Badge value={proposal.verification?.status ?? 'not_started'} /> },
                ]}
              />
              {can('remediation:execute') && proposal.status === 'approved' ? (
                <button className="btn btn-danger" onClick={() => setExecuteOpen(true)}>
                  <Play size={15} /> Execute approved script
                </button>
              ) : (
                <div className="xsmall dim">
                  {proposal.status === 'approved'
                    ? 'Your role cannot execute remediation.'
                    : 'Execution becomes available only after approval.'}
                </div>
              )}
              {proposal.status === 'verification_required' && can('remediation:execute') ? (
                <button className="btn" onClick={() => verify.mutate()} disabled={verify.isPending}>
                  {verify.isPending ? <span className="spinner" /> : <CheckCircle2 size={15} />} Run verification
                </button>
              ) : null}
            </div>
          </Card>

          {proposal.finding ? (
            <Card>
              <CardHead title="Source finding" />
              <div className="card-body">
                <Link to={`/findings/${proposal.finding._id}`} className="cell-strong small">{proposal.finding.title}</Link>
                <div className="row mt-8">
                  <SeverityBadge value={proposal.finding.severity} />
                  <Badge value={proposal.finding.status} />
                </div>
              </div>
            </Card>
          ) : null}
        </div>
      </div>

      {decisionOpen ? (
        <DecisionModal
          onClose={() => setDecisionOpen(false)}
          onDone={() => { setDecisionOpen(false); invalidate(); }}
          proposalId={proposalId}
        />
      ) : null}
      {executeOpen ? (
        <ExecuteModal
          proposalId={proposalId}
          expectedHash={script.hash}
          onClose={() => setExecuteOpen(false)}
          onDone={() => { setExecuteOpen(false); invalidate(); }}
        />
      ) : null}
    </div>
  );
}

function DecisionModal({ proposalId, onClose, onDone }: { proposalId: string; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [decision, setDecision] = useState('approve');
  const [comment, setComment] = useState('');
  const mutation = useMutation({
    mutationFn: () => api.post(`/remediation/proposals/${proposalId}/decision`, { decision, comment: comment || undefined }),
    onSuccess: () => {
      toast.success(decision === 'approve' ? 'Approved. Execution remains a separate manual action.' : 'Decision recorded.');
      onDone();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <Modal
      title="Record approval decision"
      subtitle="The stored script hash is captured with your decision."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={() => mutation.mutate()} disabled={mutation.isPending}>
            {mutation.isPending ? <span className="spinner" /> : <ShieldCheck size={15} />} Submit decision
          </button>
        </>
      }
    >
      <div className="field">
        <label className="field-label">Decision</label>
        <select className="select" value={decision} onChange={(event) => setDecision(event.target.value)}>
          <option value="approve">Approve (execution still separate)</option>
          <option value="reject">Reject</option>
          <option value="request_modification">Request modification</option>
          <option value="defer">Defer</option>
          <option value="accept_risk">Accept risk (no execution)</option>
        </select>
      </div>
      <div className="field">
        <label className="field-label">Comment</label>
        <textarea className="textarea" value={comment} onChange={(event) => setComment(event.target.value)} placeholder="Review notes, preconditions verified, rollback plan…" />
      </div>
      <div className="alert alert-warning">
        <AlertTriangle size={16} />
        <span>Only approve scripts you have read in full and independently validated. Approval does not bypass execution allowlists.</span>
      </div>
    </Modal>
  );
}

function ExecuteModal({
  proposalId,
  expectedHash,
  onClose,
  onDone,
}: {
  proposalId: string;
  expectedHash: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const toast = useToast();
  const [hash, setHash] = useState('');
  const mutation = useMutation({
    mutationFn: () => api.post<{ executionId: string; message?: string }>(`/remediation/proposals/${proposalId}/execute`, { confirmScriptHash: hash }),
    onSuccess: (result) => {
      toast.success(result.message ?? `Execution ${result.executionId} submitted. Verification is still required.`);
      onDone();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <Modal
      title="Execute approved remediation"
      subtitle="This is a real, privileged action on the target host. Type the full script hash to confirm."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-danger" onClick={() => mutation.mutate()} disabled={mutation.isPending || hash.trim() !== expectedHash}>
            {mutation.isPending ? <span className="spinner" /> : <Play size={15} />} Execute now
          </button>
        </>
      }
    >
      <div className="alert alert-danger" style={{ marginBottom: 14 }}>
        <AlertTriangle size={16} />
        <span>Execution uses the restricted SSH adapter, requires the target to satisfy the allowlist, and never proves resolution by itself.</span>
      </div>
      <div className="field">
        <label className="field-label">Full script SHA-256</label>
        <input className="input mono" value={hash} onChange={(event) => setHash(event.target.value)} placeholder={expectedHash} spellCheck={false} />
        <div className="field-help">Copy the hash from the Script tab. It must match exactly.</div>
      </div>
    </Modal>
  );
}
