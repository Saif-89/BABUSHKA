import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, FileSearch, ListChecks, RefreshCw, ShieldCheck } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { ComplianceResponse, ScaCheck, ScaPolicyDetail } from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  DefinitionList,
  EmptyState,
  ErrorState,
  LoadingBlock,
  Modal,
  SeverityBadge,
  Stat,
  Tabs,
} from '../components/ui';

const clamp = (value: number) => Math.max(0, Math.min(100, value));

export function CompliancePage() {
  const [selected, setSelected] = useState<{ agentId: string; policyId: string; hostname: string } | null>(null);
  const query = useQuery({
    queryKey: ['compliance'],
    queryFn: () => api.get<ComplianceResponse>('/compliance'),
    refetchInterval: 60_000,
  });

  if (query.isLoading) return <LoadingBlock rows={10} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;
  const summary = data.summary;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Compliance</h1>
          <p className="page-desc">
            Live Security Configuration Assessment (SCA) results pulled from Wazuh for every managed agent and policy. Checks are
            reported as passed, failed or invalid exactly as the agent evaluated them; no score is estimated for an agent that
            has not reported.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={() => void query.refetch()} disabled={query.isFetching}>
            {query.isFetching ? <span className="spinner" /> : <RefreshCw size={15} />} Refresh
          </button>
        </div>
      </div>

      {!data.connected ? (
        <div className="alert alert-danger">
          <AlertTriangle size={16} />
          <span>
            <strong>Live SCA data is unavailable.</strong> {data.error ?? data.integration.message ?? 'Wazuh did not return SCA data.'}
          </span>
        </div>
      ) : null}

      <div className="alert alert-info">
        <ShieldCheck size={16} />
        <span>
          <strong>How the score is calculated.</strong> Wazuh SCA score = passed ÷ (passed + failed). Invalid checks (not
          applicable, error or not evaluated on this host) are counted separately and excluded from the score. An asset's score
          is the weighted aggregate of its policies; the fleet score is the aggregate of all policies.
        </span>
      </div>

      <div className="grid grid-4">
        <Stat
          label="Fleet weighted score"
          value={summary?.weightedScore != null ? `${summary.weightedScore}%` : '—'}
          hint={summary ? `${summary.passed} passed · ${summary.failed} failed · ${summary.invalid} invalid` : 'no SCA data'}
          tone={summary?.weightedScore != null && summary.weightedScore >= 70 ? 'success' : undefined}
          icon={<ShieldCheck size={18} />}
        />
        <Stat
          label="Assets reporting policies"
          value={summary ? `${summary.assetsWithPolicies}/${summary.assets}` : '—'}
          hint={summary ? `${summary.policies} policy result(s) · ${summary.assetsWithErrors} error(s)` : undefined}
          icon={<ListChecks size={18} />}
        />
        <Stat
          label="Failed checks"
          value={summary?.failed ?? '—'}
          hint={summary ? `of ${summary.totalChecks} total checks` : undefined}
          tone={(summary?.failed ?? 0) > 0 ? 'high' : undefined}
        />
        <Stat
          label="Open baseline findings"
          value={summary?.openBaselineFindings ?? '—'}
          hint="from the latest wazuh-sca assessment"
          tone={(summary?.openBaselineFindings ?? 0) > 0 ? 'medium' : undefined}
        />
      </div>

      <div className="grid grid-2">
        <Card>
          <CardHead title="Wazuh integration" subtitle="Live SCA queries use this connection" />
          <div className="card-body">
            <DefinitionList
              rows={[
                {
                  label: 'State',
                  value: (
                    <span className="row" style={{ gap: 8 }}>
                      <Badge value={data.integration.state} />
                      <span className="small muted">{data.integration.message ?? '—'}</span>
                    </span>
                  ),
                },
                { label: 'Enabled', value: data.integration.enabled ? 'Yes' : 'No' },
                { label: 'Configured', value: data.integration.configured ? 'Yes' : 'No' },
                { label: 'Last checked', value: formatDate(data.integration.lastCheckedAt) },
                { label: 'Missing settings', value: data.integration.missing?.length ? data.integration.missing.join(', ') : 'none' },
              ]}
            />
          </div>
        </Card>

        <Card>
          <CardHead
            title="Last SCA baseline run"
            subtitle="Baseline findings are stored by the assessment worker"
            actions={
              <Link to="/assessments" className="btn btn-sm">
                Open assessments
              </Link>
            }
          />
          <div className="card-body">
            {data.lastBaseline ? (
              <DefinitionList
                rows={[
                  { label: 'Run', value: <span className="mono small">{data.lastBaseline.runId}</span> },
                  { label: 'Status', value: <Badge value={data.lastBaseline.status} /> },
                  { label: 'Started', value: formatDate(data.lastBaseline.startedAt) },
                  { label: 'Finished', value: formatDate(data.lastBaseline.finishedAt) },
                  { label: 'Open baseline findings', value: summary?.openBaselineFindings ?? 0 },
                ]}
              />
            ) : (
              <EmptyState title="No SCA baseline run recorded" description="Run an assessment with the wazuh-sca source to store baseline checks as findings." />
            )}
          </div>
        </Card>
      </div>

      {data.assets.length === 0 ? (
        <Card>
          <div className="empty">
            <div className="empty-title">No managed assets to evaluate</div>
            <div className="empty-desc">Assets are synced from Wazuh. Once agents are enrolled their SCA policies appear here.</div>
          </div>
        </Card>
      ) : (
        data.assets.map((asset) => (
          <Card key={asset.assetId}>
            <CardHead
              title={
                <span className="row" style={{ gap: 8 }}>
                  {asset.hostname}
                  <Badge value={asset.agentStatus ?? 'unknown'} />
                </span>
              }
              subtitle={`${asset.ip ?? '—'} · ${asset.os ?? 'unknown OS'} · Wazuh agent ${asset.agentId ?? '—'} · ${asset.policies.length} polic${asset.policies.length === 1 ? 'y' : 'ies'}`}
              actions={
                <div className="score-bar-row" style={{ minWidth: 220 }}>
                  <div className="progress">
                    <span style={{ width: `${clamp(asset.score ?? 0)}%` }} />
                  </div>
                  <span className="score-value">{asset.score != null ? `${asset.score}%` : '—'}</span>
                </div>
              }
            />
            <div className="card-body stack">
              <div className="metric-row">
                <span>
                  <strong>{asset.pass}</strong> passed
                </span>
                <span>
                  <strong>{asset.fail}</strong> failed
                </span>
                <span>
                  <strong>{asset.invalid}</strong> invalid
                </span>
                <span>
                  <strong>{asset.total}</strong> total checks
                </span>
                <span>
                  <strong>{asset.openBaselineFindings ?? 0}</strong> open baseline findings
                </span>
              </div>
              {asset.error ? (
                <div className="alert alert-warning small">
                  <AlertTriangle size={14} />
                  <span>{asset.error}</span>
                </div>
              ) : null}
              {asset.policies.length === 0 ? (
                <div className="small dim">No SCA policy is reported for this agent yet.</div>
              ) : (
                <div className="table-wrap">
                  <table className="data compact">
                    <thead>
                      <tr>
                        <th>Policy</th>
                        <th>Checks</th>
                        <th>Score</th>
                        <th>Last scan</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {asset.policies.map((policy) => (
                        <tr key={policy.policyId}>
                          <td>
                            <div className="cell-strong small">{policy.name}</div>
                            <div className="xsmall dim mono">{policy.policyId}</div>
                          </td>
                          <td>
                            <div className="small">
                              <span className="mono">{policy.pass}</span> passed · <span className="mono">{policy.fail}</span> failed
                            </div>
                            <div className="xsmall dim">
                              <span className="mono">{policy.invalid}</span> invalid · <span className="mono">{policy.total}</span> total
                            </div>
                          </td>
                          <td>
                            <div className="score-bar-row" style={{ minWidth: 100 }}>
                              <div className="progress">
                                <span style={{ width: `${clamp(policy.score ?? 0)}%` }} />
                              </div>
                              <span className="mono small">{policy.score ?? 0}%</span>
                            </div>
                          </td>
                          <td className="cell-muted small" title={formatDate(policy.endScan ?? policy.startScan)}>
                            {timeAgo(policy.endScan ?? policy.startScan)}
                          </td>
                          <td>
                            {asset.agentId ? (
                              <button
                                className="btn btn-sm"
                                onClick={() =>
                                  setSelected({ agentId: asset.agentId as string, policyId: policy.policyId, hostname: asset.hostname })
                                }
                              >
                                <FileSearch size={13} /> View checks
                              </button>
                            ) : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Card>
        ))
      )}

      {selected ? (
        <PolicyModal
          agentId={selected.agentId}
          policyId={selected.policyId}
          hostname={selected.hostname}
          onClose={() => setSelected(null)}
        />
      ) : null}
    </div>
  );
}

function PolicyModal({
  agentId,
  policyId,
  hostname,
  onClose,
}: {
  agentId: string;
  policyId: string;
  hostname: string;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<'overview' | 'failed' | 'invalid' | 'findings'>('overview');
  const query = useQuery({
    queryKey: ['compliance-policy', agentId, policyId],
    queryFn: () => api.get<ScaPolicyDetail>(`/compliance/policy/${encodeURIComponent(agentId)}/${encodeURIComponent(policyId)}`),
  });
  const data = query.data;

  return (
    <Modal wide title={data?.policy?.name ?? 'SCA policy checks'} subtitle={`${hostname} · agent ${agentId} · ${policyId}`} onClose={onClose}>
      {query.isLoading ? (
        <LoadingBlock rows={6} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : data ? (
        <div>
          <div className="row" style={{ gap: 12, marginBottom: 12 }}>
            <span className="score-value">{data.summary.score != null ? `${data.summary.score}%` : '—'}</span>
            <div className="metric-row">
              <span>
                <strong>{data.summary.passed}</strong> passed
              </span>
              <span>
                <strong>{data.summary.failed}</strong> failed
              </span>
              <span>
                <strong>{data.summary.invalid}</strong> invalid
              </span>
              <span>
                <strong>{data.summary.total}</strong> total
              </span>
            </div>
          </div>
          <Tabs
            active={tab}
            onChange={setTab}
            tabs={[
              { id: 'overview', label: 'Overview' },
              { id: 'failed', label: 'Failed checks', count: data.failed.length },
              { id: 'invalid', label: 'Invalid checks', count: data.invalid.length },
              { id: 'findings', label: 'Open findings', count: data.findings.length },
            ]}
          />
          {tab === 'overview' ? (
            <div className="stack">
              {data.policy ? (
                <DefinitionList
                  rows={[
                    { label: 'Policy ID', value: <span className="mono small">{data.policy.policyId}</span> },
                    { label: 'Description', value: data.policy.description ?? '—' },
                    { label: 'Wazuh score', value: `${data.policy.score}%` },
                    { label: 'Last scan', value: formatDate(data.policy.endScan ?? data.policy.startScan) },
                    {
                      label: 'Asset',
                      value: data.asset ? `${data.asset.hostname}${data.asset.ip ? ` (${data.asset.ip})` : ''}` : hostname,
                    },
                    { label: 'Checked at', value: formatDate(data.generatedAt) },
                  ]}
                />
              ) : null}
              <div>
                <div className="field-label">Compliance frameworks referenced by checks</div>
                {data.frameworks.length === 0 ? (
                  <div className="small dim">No framework mappings were returned for this policy.</div>
                ) : (
                  <div className="table-wrap">
                    <table className="data">
                      <thead>
                        <tr>
                          <th>Framework</th>
                          <th>Passed</th>
                          <th>Failed</th>
                          <th>Total</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.frameworks.map((framework) => (
                          <tr key={framework.name}>
                            <td className="cell-strong small">{framework.name}</td>
                            <td className="mono small">{framework.passed}</td>
                            <td className="mono small">{framework.failed}</td>
                            <td className="mono small">{framework.total}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          ) : null}
          {tab === 'failed' ? <CheckTable checks={data.failed} empty="No failed checks were returned for this policy." /> : null}
          {tab === 'invalid' ? <CheckTable checks={data.invalid} empty="No invalid checks were returned for this policy." /> : null}
          {tab === 'findings' ? (
            data.findings.length === 0 ? (
              <EmptyState
                title="No open baseline findings"
                description="Open wazuh-sca baseline findings for this asset and policy appear here after an assessment run."
              />
            ) : (
              <div className="table-wrap" style={{ maxHeight: 420, overflowY: 'auto' }}>
                <table className="data">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Finding</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.findings.map((finding) => (
                      <tr key={finding._id}>
                        <td>
                          <SeverityBadge value={finding.severity} />
                        </td>
                        <td>
                          <Link to={`/findings/${finding._id}`} className="cell-strong small">
                            {finding.title}
                          </Link>
                        </td>
                        <td>
                          <Badge value={finding.status} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}

function CheckTable({ checks, empty }: { checks: ScaCheck[]; empty: string }) {
  if (checks.length === 0) return <div className="small dim">{empty}</div>;
  const shown = checks.slice(0, 250);
  return (
    <div className="stack-sm">
      {checks.length > shown.length ? (
        <div className="xsmall dim">
          Showing the first {shown.length} of {checks.length} checks returned by Wazuh.
        </div>
      ) : null}
      <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
        <table className="data">
          <thead>
            <tr>
              <th>Check</th>
              <th>Details</th>
              <th>Compliance mappings</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((check) => (
              <tr key={check.id}>
                <td>
                  <div className="cell-strong small">{check.title}</div>
                  <div className="xsmall dim mono">{check.id}</div>
                  <div className="xsmall dim" style={{ marginTop: 2 }}>
                    result: {titleCase(check.result)}
                  </div>
                </td>
                <td className="cell-muted small cell-wrap">
                  {check.description || check.rationale || '—'}
                  {check.command || check.file || check.process ? (
                    <div className="xsmall dim mono" style={{ marginTop: 4 }}>
                      {check.command ?? check.file ?? check.process}
                    </div>
                  ) : null}
                </td>
                <td>
                  <div className="chip-row">
                    {(check.compliance ?? []).length === 0 ? (
                      <span className="dim small">—</span>
                    ) : (
                      (check.compliance ?? []).slice(0, 6).map((entry, index) => (
                        <span key={index} className="chip xsmall">
                          {entry}
                        </span>
                      ))
                    )}
                  </div>
                </td>
                <td className="cell-muted small cell-wrap">{check.reason || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
