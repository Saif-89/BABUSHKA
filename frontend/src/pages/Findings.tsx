import { useDeferredValue, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, BrainCircuit, Search, ShieldCheck, Sparkles, Wrench } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { AiAnalysisRow, FindingRow, Paginated, RemediationProposal } from '../lib/types';
import { formatDate, percent, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  DefinitionList,
  EmptyState,
  ErrorState,
  JsonView,
  LoadingBlock,
  Pagination,
  SeverityBadge,
  Stat,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface FindingsSummary {
  total: number;
  bySeverity: Array<{ severity: string; count: number }>;
  byStatus: Array<{ status: string; count: number }>;
  bySource: Array<{ source: string; count: number }>;
  byCategory: Array<{ category: string; count: number }>;
}

const severities = ['critical', 'high', 'medium', 'low', 'informational'];
const findingStatuses = ['open', 'acknowledged', 'remediation_pending', 'resolved', 'false_positive', 'accepted_risk', 'reopened'];

export function FindingsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const viewType = location.pathname.endsWith('/vulnerabilities')
    ? 'vulnerability'
    : location.pathname.endsWith('/compliance')
      ? 'compliance'
      : 'all';
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('open');
  const [source, setSource] = useState(viewType === 'vulnerability' ? 'wazuh-vulnerability' : '');
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);

  const summary = useQuery({
    queryKey: ['findings-summary'],
    queryFn: () => api.get<FindingsSummary>('/findings/summary'),
  });

  const query = useQuery({
    queryKey: ['findings', { page, severity, status, source, search: deferredSearch }],
    queryFn: () =>
      api.get<Paginated<FindingRow>>('/findings', {
        page,
        pageSize: 25,
        severity: severity || undefined,
        status: status || undefined,
        source: source || undefined,
        search: deferredSearch || undefined,
      }),
    placeholderData: (previous) => previous,
  });

  const sumFor = (key: string, value: string) =>
    (summary.data?.bySeverity.find((entry) => entry.severity === value)?.count ??
      summary.data?.byStatus.find((entry) => entry.status === value)?.count ??
      summary.data?.[key as keyof FindingsSummary]) as number | undefined;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">
            {viewType === 'vulnerability' ? 'Vulnerabilities' : viewType === 'compliance' ? 'Compliance' : 'Findings'}
          </h1>
          <p className="page-desc">
            Consolidated posture findings from Wazuh vulnerability detection, SCA, rootcheck, Lynis and OpenSCAP. Identical
            defects are deduplicated by fingerprint across assessment runs.
          </p>
        </div>
      </div>

      <div className="grid grid-4">
        <Stat label="Total findings" value={summary.data?.total ?? '—'} />
        <Stat label="Critical + high open" value={(sumFor('severity', 'critical') ?? 0) + (sumFor('severity', 'high') ?? 0)} tone="high" />
        <Stat label="Open" value={sumFor('status', 'open') ?? 0} tone="medium" />
        <Stat label="Awaiting verification" value={sumFor('status', 'remediation_pending') ?? 0} />
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <div className="search-box">
              <Search />
              <input
                className="input"
                placeholder="Search title, CVE, control, host…"
                value={search}
                onChange={(event) => { setSearch(event.target.value); setPage(1); }}
              />
            </div>
            <select className="select" value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(1); }}>
              <option value="">All severities</option>
              {severities.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
            </select>
            <select className="select" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}>
              <option value="">All statuses</option>
              {findingStatuses.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
            </select>
            <select className="select" value={source} onChange={(event) => { setSource(event.target.value); setPage(1); }}>
              <option value="">All sources</option>
              {['wazuh-vulnerability', 'wazuh-sca', 'wazuh-rootcheck', 'lynis', 'openscap', 'manual'].map((value) => (
                <option key={value} value={value}>{value}</option>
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
              title="No findings match"
              description="Findings are produced only by real assessment sources. If Wazuh vulnerability detection is disabled, vulnerability findings will not exist — that is reported in the assessments view instead of being simulated."
              action={<Link className="btn btn-sm" to="/assessments">Go to assessments</Link>}
            />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Source</th><th>Status</th><th>Last detected</th></tr>
              </thead>
              <tbody>
                {query.data?.items.map((finding) => (
                  <tr key={finding._id} className="clickable" onClick={() => navigate(`/findings/${finding._id}`)}>
                    <td><SeverityBadge value={finding.severity} /></td>
                    <td>
                      <div className="cell-strong cell-truncate">{finding.title}</div>
                      <div className="xsmall dim">
                        {finding.cve ? <span className="mono">{finding.cve}</span> : titleCase(finding.category)}
                        {finding.controlRef ? ` · ${finding.controlRef}` : ''}
                      </div>
                    </td>
                    <td className="cell-muted">{finding.assetHostname ?? finding.assetId}</td>
                    <td className="cell-muted small">{finding.source}</td>
                    <td><Badge value={finding.status} /></td>
                    <td className="cell-muted small" title={formatDate(finding.lastDetectedAt)}>{timeAgo(finding.lastDetectedAt)}</td>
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

export function FindingDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'overview' | 'evidence' | 'ai' | 'remediation'>('overview');

  const query = useQuery({
    queryKey: ['finding', id],
    queryFn: () => api.get<FindingRow>(`/findings/${id}`),
    enabled: Boolean(id),
  });

  const analyze = useMutation({
    mutationFn: () => api.post<{ analysisId: string; output: unknown; warning?: string }>(`/findings/${id}/analyze`),
    onSuccess: (result) => {
      toast.success('Dolphin analysis completed.');
      if (result.warning) toast.error(result.warning);
      void queryClient.invalidateQueries({ queryKey: ['finding', id] });
      void queryClient.invalidateQueries({ queryKey: ['ai-status'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const draft = useMutation({
    mutationFn: () => api.post<{ proposalId?: string; draft?: unknown }>('/ai/remediation-draft/' + id, {}),
    onSuccess: () => {
      toast.success('AI draft proposal created. It still requires independent validation and human approval.');
      void queryClient.invalidateQueries({ queryKey: ['finding', id] });
      void queryClient.invalidateQueries({ queryKey: ['remediation-proposals'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const update = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/findings/${id}`, body),
    onSuccess: () => {
      toast.success('Finding updated.');
      void queryClient.invalidateQueries({ queryKey: ['finding', id] });
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
      void queryClient.invalidateQueries({ queryKey: ['findings-summary'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const finding = query.data;
  if (!finding) return null;
  const analysis = finding.aiAnalysis;
  const proposals = finding.remediationProposals ?? [];

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/findings" className="row small dim" style={{ gap: 6, marginBottom: 6 }}>
            <ArrowLeft size={13} /> Back to findings
          </Link>
          <h1 className="page-title">{finding.title}</h1>
          <p className="page-desc">
            {finding.assetHostname ?? finding.assetId} · {finding.source} · detected {formatDate(finding.lastDetectedAt)}
          </p>
        </div>
        <div className="page-actions">
          <SeverityBadge value={finding.severity} />
          <Badge value={finding.status} />
          {can('ai:analyze') ? (
            <button className="btn" onClick={() => analyze.mutate()} disabled={analyze.isPending}>
              {analyze.isPending ? <span className="spinner" /> : <BrainCircuit size={15} />} Analyze with Dolphin
            </button>
          ) : null}
          {can('remediation:propose') ? (
            <button className="btn" onClick={() => draft.mutate()} disabled={draft.isPending}>
              {draft.isPending ? <span className="spinner" /> : <Sparkles size={15} />} Draft remediation
            </button>
          ) : null}
        </div>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'evidence', label: 'Evidence', count: finding.evidence?.length },
          { id: 'ai', label: 'Dolphin analysis' },
          { id: 'remediation', label: 'Remediation', count: proposals.length },
        ]}
      />

      {tab === 'overview' ? (
        <div className="detail-grid">
          <div className="stack">
            <Card>
              <CardHead title="Description" />
              <div className="card-body">
                <p className="small" style={{ whiteSpace: 'pre-wrap', color: 'var(--text-muted)', marginBottom: 16 }}>{finding.description}</p>
                <DefinitionList
                  rows={[
                    { label: 'Category', value: titleCase(finding.category) },
                    { label: 'Source', value: finding.source },
                    { label: 'CVE', value: finding.cve ?? '—' },
                    { label: 'Control', value: finding.controlRef ?? '—' },
                    { label: 'Benchmark', value: finding.benchmark ?? '—' },
                    { label: 'Confidence', value: percent((finding.confidence ?? 0) * 100) },
                    { label: 'First detected', value: formatDate(finding.firstDetectedAt) },
                    { label: 'Last detected', value: formatDate(finding.lastDetectedAt) },
                    { label: 'Fingerprint', value: <span className="mono xsmall">{finding.fingerprint}</span> },
                  ]}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="Expected vs observed" />
              <div className="card-body">
                <div className="form-row">
                  <div>
                    <div className="field-label">Expected</div>
                    <pre className="code-block" style={{ maxHeight: 220 }}>{finding.expected || 'Not recorded by the source.'}</pre>
                  </div>
                  <div>
                    <div className="field-label">Observed</div>
                    <pre className="code-block" style={{ maxHeight: 220 }}>{finding.observed || 'Not recorded by the source.'}</pre>
                  </div>
                </div>
              </div>
            </Card>

            <Card>
              <CardHead title="Source remediation guidance" subtitle="Reference only — never executed verbatim" />
              <div className="card-body">
                <pre className="code-block" style={{ maxHeight: 260 }}>{finding.remediation || 'No remediation guidance supplied by the source.'}</pre>
              </div>
            </Card>
          </div>

          <div className="stack">
            <Card>
              <CardHead title="Triage" subtitle="Status changes are audited; resolution requires a reason" />
              <div className="card-body">
                <FindingStatusForm
                  initialStatus={finding.status}
                  initialSeverity={finding.severity}
                  disabled={!can('findings:write') || update.isPending}
                  onSubmit={(body) => update.mutate(body)}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="Verification" />
              <div className="card-body">
                <DefinitionList
                  rows={[
                    { label: 'Result', value: finding.verification?.result ? <Badge value={finding.verification.result} /> : '—' },
                    { label: 'Method', value: finding.verification?.method ?? '—' },
                    { label: 'Verified at', value: formatDate(finding.verification?.lastVerifiedAt) },
                    { label: 'Status reason', value: finding.statusReason ?? '—' },
                  ]}
                />
              </div>
            </Card>

            <Card>
              <CardHead title="Remediation summaries" />
              <div className="card-body stack-sm">
                {proposals.length === 0 ? (
                  <div className="small dim">No proposals exist for this finding.</div>
                ) : (
                  proposals.map((proposal) => (
                    <Link key={proposal._id} to={`/remediation/${proposal._id}`} className="row-between" style={{ gap: 8 }}>
                      <span className="small cell-strong">{proposal.title}</span>
                      <Badge value={proposal.status} />
                    </Link>
                  ))
                )}
              </div>
            </Card>
          </div>
        </div>
      ) : null}

      {tab === 'evidence' ? (
        <div className="stack">
          <Card>
            <CardHead title="Collected evidence" subtitle="Stored raw values are shown as inert JSON" />
            <div className="card-body stack">
              {(finding.evidence?.length ?? 0) === 0 ? (
                <EmptyState title="No structured evidence" description="The source did not supply additional evidence records." />
              ) : (
                finding.evidence?.map((entry, index) => (
                  <div key={index}>
                    <div className="row-between">
                      <span className="small cell-strong">{entry.description ?? entry.source ?? `Evidence ${index + 1}`}</span>
                      <span className="xsmall dim">{formatDate(entry.collectedAt)}</span>
                    </div>
                    <div className="form-row mt-8">
                      <div>
                        <div className="field-label">Expected</div>
                        <JsonView value={entry.expected ?? {}} maxHeight={200} />
                      </div>
                      <div>
                        <div className="field-label">Observed</div>
                        <JsonView value={entry.observed ?? {}} maxHeight={200} />
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'ai' ? (
        <AiPanel analysis={analysis} onAnalyze={can('ai:analyze') ? () => analyze.mutate() : undefined} busy={analyze.isPending} />
      ) : null}

      {tab === 'remediation' ? (
        <div className="stack">
          <div className="alert alert-warning">
            <Wrench size={16} />
            <span>
              Remediation proposals never execute from this screen. Approval and execution are separate permissions, scripts are
              frozen by hash at approval, and verification is mandatory after execution.
            </span>
          </div>
          <Card>
            <CardHead
              title="Proposals"
              actions={
                can('remediation:propose') ? (
                  <Link to="/remediation" className="btn btn-sm">Open Remediation Center</Link>
                ) : null
              }
            />
            <div className="table-wrap">
              {proposals.length === 0 ? (
                <EmptyState title="No remediation proposals" description="Create a manual proposal or ask Dolphin for a draft, then review it independently." />
              ) : (
                <table className="data">
                  <thead><tr><th>Title</th><th>Risk</th><th>Validation</th><th>Status</th><th>Created</th></tr></thead>
                  <tbody>
                    {proposals.map((proposal) => (
                      <tr key={proposal._id}>
                        <td><Link to={`/remediation/${proposal._id}`} className="cell-strong">{proposal.title}</Link></td>
                        <td><Badge value={proposal.riskLevel} /></td>
                        <td><Badge value={proposal.validation?.status} /></td>
                        <td><Badge value={proposal.status} /></td>
                        <td className="cell-muted small">{timeAgo(proposal.createdAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Card>
        </div>
      ) : null}
    </div>
  );
}

function FindingStatusForm({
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
  const [reason, setReason] = useState('');

  return (
    <div>
      <div className="form-row">
        <div className="field">
          <label className="field-label">Status</label>
          <select className="select" value={status} onChange={(event) => setStatus(event.target.value)} disabled={disabled}>
            {findingStatuses.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
          </select>
        </div>
        <div className="field">
          <label className="field-label">Severity</label>
          <select className="select" value={severity} onChange={(event) => setSeverity(event.target.value)} disabled={disabled}>
            {severities.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
          </select>
        </div>
      </div>
      <div className="field">
        <label className="field-label">Reason</label>
        <textarea
          className="textarea"
          value={reason}
          onChange={(event) => setReason(event.target.value)}
          placeholder="Required for accepted risk or manual resolution."
          disabled={disabled}
        />
      </div>
      <button
        className="btn btn-primary"
        disabled={disabled}
        onClick={() => onSubmit({ status, severity, statusReason: reason || undefined })}
      >
        Save triage
      </button>
    </div>
  );
}

function AiPanel({ analysis, onAnalyze, busy }: { analysis?: AiAnalysisRow | null; onAnalyze?: () => void; busy?: boolean }) {
  const output = (analysis?.output ?? null) as Record<string, any> | null;
  return (
    <div className="detail-grid">
      <div className="stack">
        <Card>
          <CardHead
            title="Dolphin assessment"
            subtitle={analysis ? `${analysis.model ?? 'local model'} · ${formatDate(analysis.createdAt)}` : 'No analysis exists yet'}
            actions={
              onAnalyze ? (
                <button className="btn btn-sm" onClick={onAnalyze} disabled={busy}>
                  {busy ? <span className="spinner" /> : <BrainCircuit size={14} />} {analysis ? 'Re-analyze' : 'Analyze'}
                </button>
              ) : null
            }
          />
          <div className="card-body">
            {!analysis ? (
              <EmptyState
                title="No Dolphin analysis"
                description="The local model can summarise evidence and recommend investigation steps. It can never execute tools or approve remediation."
              />
            ) : analysis.status !== 'completed' || !output ? (
              <div className="stack-sm">
                <Badge value={analysis.status} />
                <div className="small muted">{analysis.error ?? 'The model did not return schema-valid JSON. The raw response is retained for review but was not interpreted.'}</div>
                {analysis.rawOutput ? <JsonView value={analysis.rawOutput} maxHeight={260} /> : null}
              </div>
            ) : (
              <div className="stack">
                <div>
                  <div className="field-label">Summary</div>
                  <p className="small">{output.summary}</p>
                </div>
                <div>
                  <div className="field-label">Assessment</div>
                  <p className="small muted" style={{ whiteSpace: 'pre-wrap' }}>{output.assessment}</p>
                </div>
                <div className="form-row">
                  <div>
                    <div className="field-label">Confidence</div>
                    <div className="mono">{percent((output.confidence ?? 0) * 100)}</div>
                  </div>
                  <div>
                    <div className="field-label">False-positive likelihood</div>
                    <Badge value={String(output.falsePositiveLikelihood ?? 'unknown')} />
                  </div>
                </div>
                <div>
                  <div className="field-label">Risk factors</div>
                  <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
                    {(output.riskFactors ?? []).map((item: string, index: number) => <li key={index}>{item}</li>)}
                  </ul>
                </div>
                <div>
                  <div className="field-label">Recommended actions (advisory only)</div>
                  <div className="stack-sm">
                    {(output.recommendedActions ?? []).map((action: Record<string, string>, index: number) => (
                      <div key={index} className="row-between" style={{ alignItems: 'flex-start' }}>
                        <span className="small">{action.action}</span>
                        <Badge value={action.priority} />
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="field-label">Investigation steps</div>
                  <ol className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
                    {(output.investigationSteps ?? []).map((item: string, index: number) => <li key={index}>{item}</li>)}
                  </ol>
                </div>
              </div>
            )}
          </div>
        </Card>
      </div>
      <div className="stack">
        <Card>
          <CardHead title="Safety metadata" />
          <div className="card-body">
            <DefinitionList
              rows={[
                { label: 'Status', value: <Badge value={analysis?.status ?? 'not started'} /> },
                { label: 'Model', value: analysis?.model ?? '—' },
                { label: 'Prompt version', value: analysis?.promptVersion ?? '—' },
                { label: 'Duration', value: analysis?.durationMs ? `${analysis.durationMs} ms` : '—' },
                { label: 'Injection signals', value: analysis?.safety?.injectionSignals?.join(', ') || 'none detected' },
                { label: 'Truncated input', value: analysis?.safety?.truncated ? 'Yes' : 'No' },
              ]}
            />
          </div>
        </Card>
        {analysis?.output ? (
          <Card>
            <CardHead title="Structured JSON output" />
            <div className="card-body"><JsonView value={analysis.output} maxHeight={380} /></div>
          </Card>
        ) : null}
      </div>
    </div>
  );
}
