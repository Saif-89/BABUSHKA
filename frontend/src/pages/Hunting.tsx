import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BrainCircuit, Crosshair, Play, Search, Sparkles } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { HuntCampaign, HuntResult, Paginated } from '../lib/types';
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
  Stat,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface HuntingStats {
  campaigns: number;
  openResults: number;
  byClassification: Array<{ classification: string; count: number }>;
  bySeverity: Array<{ severity: string; count: number }>;
  recent: Array<{ runId: string; status: string; startedAt?: string; finishedAt?: string; scenarios: string[] }>;
  scenarios: Array<{ id: string; name: string; description: string }>;
}

interface HuntPlan {
  scenarios: Array<{ id: string; name: string; description: string }>;
  hours: number;
  rationale: string;
  requiresConfirmation: true;
  dataSource: string;
  message: string;
}

export function HuntingPage() {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'campaigns' | 'results' | 'scenarios'>('campaigns');
  const [runOpen, setRunOpen] = useState(false);
  const [selectedResult, setSelectedResult] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [huntIntent, setHuntIntent] = useState('');
  const [huntHours, setHuntHours] = useState(24);
  const [huntPlan, setHuntPlan] = useState<HuntPlan | null>(null);

  const stats = useQuery({
    queryKey: ['hunting-stats'],
    queryFn: () => api.get<HuntingStats>('/hunting/stats'),
    refetchInterval: 30_000,
  });

  const campaigns = useQuery({
    queryKey: ['hunt-campaigns', page],
    queryFn: () => api.get<Paginated<HuntCampaign>>('/hunting/campaigns', { page, pageSize: 15 }),
    placeholderData: (previous) => previous,
    enabled: tab === 'campaigns',
  });

  const [resultStatus, setResultStatus] = useState('new');
  const results = useQuery({
    queryKey: ['hunt-results', { page, resultStatus }],
    queryFn: () => api.get<Paginated<HuntResult>>('/hunting/results', { page, pageSize: 25, status: resultStatus || undefined }),
    placeholderData: (previous) => previous,
    enabled: tab === 'results',
  });

  const run = useMutation({
    mutationFn: (body: { scenarios?: string[]; hours?: number }) => api.post<{ runId: string; campaignId: string }>('/hunting/run', body),
    onSuccess: (result) => {
      setRunOpen(false);
      setHuntPlan(null);
      toast.success(`Hunt ${result.runId} started. Results appear as scenarios complete.`);
      void queryClient.invalidateQueries({ queryKey: ['hunt-campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['hunting-stats'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const planHunt = useMutation({
    mutationFn: (body: { intent: string; hours: number }) => api.post<HuntPlan>('/hunting/plan', body),
    onSuccess: (result) => {
      setHuntPlan(result);
      toast.success(`Dolphin selected ${result.scenarios.length} existing hunt scenario(s). Review before running.`);
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const triage = useMutation({
    mutationFn: ({ id, status, comment }: { id: string; status: string; comment?: string }) =>
      api.post(`/hunting/results/${id}/triage`, { status, comment }),
    onSuccess: () => {
      toast.success('Hunting result triaged.');
      setSelectedResult(null);
      void queryClient.invalidateQueries({ queryKey: ['hunt-results'] });
      void queryClient.invalidateQueries({ queryKey: ['hunting-stats'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const analyze = useMutation({
    mutationFn: (id: string) => api.post(`/hunting/results/${id}/analyze`),
    onSuccess: () => {
      toast.success('Dolphin analysis completed.');
      void queryClient.invalidateQueries({ queryKey: ['hunt-results'] });
      if (selectedResult) void queryClient.invalidateQueries({ queryKey: ['hunt-result', selectedResult] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Threat hunting</h1>
          <p className="page-desc">
            Run fixed, read-only queries against historical Wazuh alert data. Dolphin can map a plain-language request to these
            approved scenarios; it cannot invent queries, access tools or take response actions.
          </p>
        </div>
        <div className="page-actions">
          {can('hunting:run') ? (
            <button className="btn btn-primary" onClick={() => setRunOpen(true)}>
              <Play size={15} /> Run hunt
            </button>
          ) : null}
        </div>
      </div>

      <div className="grid grid-4">
        <Stat label="Campaigns" value={stats.data?.campaigns ?? '—'} icon={<Crosshair size={18} />} />
        <Stat label="Untriaged results" value={stats.data?.openResults ?? '—'} tone={(stats.data?.openResults ?? 0) > 0 ? 'high' : undefined} />
        <Stat
          label="High / critical"
          value={
            (stats.data?.bySeverity.find((entry) => entry.severity === 'critical')?.count ?? 0) +
            (stats.data?.bySeverity.find((entry) => entry.severity === 'high')?.count ?? 0)
          }
          tone="high"
        />
        <Stat label="Scenarios available" value={stats.data?.scenarios.length ?? 0} />
      </div>

      <Card>
        <CardHead title="Describe a hunt for Dolphin" subtitle="Dolphin proposes scenarios from the catalogue. You review and confirm before any query runs." />
        <div className="card-body stack">
          <div className="field">
            <label className="field-label" htmlFor="hunt-intent">What activity do you want to investigate?</label>
            <textarea
              id="hunt-intent"
              className="textarea"
              value={huntIntent}
              onChange={(event) => { setHuntIntent(event.target.value); setHuntPlan(null); }}
              maxLength={2000}
              rows={3}
              placeholder="For example: Look for repeated SSH login failures and successful logins after failures during the last day."
              disabled={!can('hunting:run') || !can('ai:analyze')}
            />
          </div>
          <div className="row-between">
            <label className="row small muted" style={{ gap: 8 }}>
              Look back
              <input
                className="input"
                style={{ width: 100 }}
                type="number"
                min={1}
                max={720}
                value={huntHours}
                onChange={(event) => { setHuntHours(Math.max(1, Math.min(720, Number(event.target.value) || 1))); setHuntPlan(null); }}
                disabled={!can('hunting:run') || !can('ai:analyze')}
              />
              hours
            </label>
            <button
              className="btn btn-primary"
              onClick={() => planHunt.mutate({ intent: huntIntent.trim(), hours: huntHours })}
              disabled={planHunt.isPending || !huntIntent.trim() || !can('hunting:run') || !can('ai:analyze')}
            >
              {planHunt.isPending ? <span className="spinner" /> : <Sparkles size={15} />}
              Ask Dolphin to plan
            </button>
          </div>
          {!can('ai:analyze') ? <div className="field-help">Your role needs AI analysis permission to request a plan.</div> : null}
          {huntPlan ? (
            <div className="alert alert-info" style={{ alignItems: 'flex-start' }}>
              <BrainCircuit size={16} />
              <div className="stack-sm" style={{ flex: 1 }}>
                <strong>Review this proposed plan</strong>
                <span>{huntPlan.rationale}</span>
                <span className="xsmall">Data source: {huntPlan.dataSource} · look-back: {huntPlan.hours} hours</span>
                <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
                  {huntPlan.scenarios.map((scenario) => <li key={scenario.id}><strong>{scenario.name}</strong> — {scenario.description}</li>)}
                </ul>
                <span className="xsmall">No hunt has run yet. Starting it executes only the listed read-only scenarios.</span>
                <div>
                  <button
                    className="btn btn-sm btn-primary"
                    onClick={() => run.mutate({ scenarios: huntPlan.scenarios.map((scenario) => scenario.id), hours: huntPlan.hours })}
                    disabled={run.isPending}
                  >
                    {run.isPending ? <span className="spinner" /> : <Play size={14} />} Confirm and run hunt
                  </button>
                  <button className="btn btn-sm btn-ghost" onClick={() => setHuntPlan(null)} disabled={run.isPending}>Discard</button>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </Card>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'campaigns', label: 'Campaigns' },
          { id: 'results', label: 'Results', count: stats.data?.openResults },
          { id: 'scenarios', label: 'Scenario catalogue', count: stats.data?.scenarios.length },
        ]}
      />

      {tab === 'campaigns' ? (
        <Card>
          <div className="table-wrap">
            {campaigns.isLoading ? (
              <LoadingBlock rows={6} />
            ) : campaigns.isError ? (
              <ErrorState message={errorMessage(campaigns.error)} onRetry={() => void campaigns.refetch()} />
            ) : (campaigns.data?.items.length ?? 0) === 0 ? (
              <EmptyState title="No hunt campaigns" description="Start a hunt to query the Wazuh indexer across one or more scenarios." />
            ) : (
              <table className="data">
                <thead><tr><th>Name</th><th>Status</th><th>Scenarios</th><th>Results</th><th>Started</th><th>Finished</th></tr></thead>
                <tbody>
                  {campaigns.data?.items.map((campaign) => (
                    <tr key={campaign._id}>
                      <td>
                        <div className="cell-strong">{campaign.name}</div>
                        <div className="xsmall dim mono">{campaign.runId}</div>
                      </td>
                      <td><Badge value={campaign.status} /></td>
                      <td className="cell-muted small">{campaign.scenarios.join(', ')}</td>
                      <td className="mono small">{campaign.stats?.results ?? campaign.stats?.findings ?? '—'}</td>
                      <td className="cell-muted small">{timeAgo(campaign.startedAt)}</td>
                      <td className="cell-muted small">{campaign.finishedAt ? formatDate(campaign.finishedAt) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {campaigns.data ? <Pagination page={page} pageSize={15} total={campaigns.data.total} onPage={setPage} /> : null}
        </Card>
      ) : null}

      {tab === 'results' ? (
        <Card>
          <div className="card-body">
            <div className="filter-bar">
              <select className="select" value={resultStatus} onChange={(event) => { setResultStatus(event.target.value); setPage(1); }}>
                <option value="">All results</option>
                {['new', 'triaged', 'dismissed', 'escalated', 'confirmed'].map((value) => (
                  <option key={value} value={value}>{titleCase(value)}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="table-wrap">
            {results.isLoading ? (
              <LoadingBlock rows={7} />
            ) : results.isError ? (
              <ErrorState message={errorMessage(results.error)} onRetry={() => void results.refetch()} />
            ) : (results.data?.items.length ?? 0) === 0 ? (
              <EmptyState title="No hunt results" description="Results are created only when a scenario query actually matches events." />
            ) : (
              <table className="data">
                <thead><tr><th>Severity</th><th>Result</th><th>Scenario</th><th>Classification</th><th>Status</th><th>Created</th></tr></thead>
                <tbody>
                  {results.data?.items.map((result) => (
                    <tr key={result._id} className="clickable" onClick={() => setSelectedResult(result._id)}>
                      <td><SeverityBadge value={result.severity} /></td>
                      <td>
                        <div className="cell-strong cell-truncate">{result.title}</div>
                        <div className="xsmall dim">{result.assetHostname ?? result.sourceIp ?? '—'}</div>
                      </td>
                      <td className="cell-muted small">{result.scenarioName ?? result.scenarioId}</td>
                      <td className="cell-muted small">{titleCase(result.classification)}</td>
                      <td><Badge value={result.status} /></td>
                      <td className="cell-muted small">{timeAgo(result.createdAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {results.data ? <Pagination page={page} pageSize={25} total={results.data.total} onPage={setPage} /> : null}
        </Card>
      ) : null}

      {tab === 'scenarios' ? (
        <div className="grid grid-2">
          {(stats.data?.scenarios ?? []).map((scenario) => (
            <Card key={scenario.id}>
              <div className="card-body">
                <div className="row-between">
                  <span className="cell-strong small">{scenario.name}</span>
                  <span className="badge badge-neutral mono xsmall">{scenario.id}</span>
                </div>
                <p className="small muted mt-8">{scenario.description}</p>
              </div>
            </Card>
          ))}
          {(stats.data?.scenarios.length ?? 0) === 0 ? <EmptyState title="Scenario catalogue unavailable" /> : null}
        </div>
      ) : null}

      {runOpen ? (
        <RunHuntModal
          scenarios={stats.data?.scenarios ?? []}
          busy={run.isPending}
          onClose={() => setRunOpen(false)}
          onSubmit={(scenarios, hours) => run.mutate({ scenarios: scenarios.length ? scenarios : undefined, hours })}
        />
      ) : null}

      {selectedResult ? (
        <HuntResultModal
          id={selectedResult}
          canTriage={can('hunting:triage')}
          canAnalyze={can('ai:analyze')}
          busy={triage.isPending || analyze.isPending}
          onTriage={(status, comment) => triage.mutate({ id: selectedResult, status, comment })}
          onAnalyze={() => analyze.mutate(selectedResult)}
          onClose={() => setSelectedResult(null)}
        />
      ) : null}
    </div>
  );
}

function RunHuntModal({
  scenarios,
  onClose,
  onSubmit,
  busy,
}: {
  scenarios: Array<{ id: string; name: string; description: string }>;
  onClose: () => void;
  onSubmit: (scenarios: string[], hours: number) => void;
  busy: boolean;
}) {
  const [selected, setSelected] = useState<string[]>([]);
  const [hours, setHours] = useState(24);

  return (
    <Modal
      title="Run a threat hunt"
      subtitle="Queries historical Wazuh alerts. No containment is ever performed by a hunt."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={() => onSubmit(selected, hours)} disabled={busy}>
            {busy ? <span className="spinner" /> : <Search size={15} />} Start hunt
          </button>
        </>
      }
    >
      <div className="field">
        <label className="field-label">Look-back window (hours)</label>
        <input
          className="input"
          type="number"
          min={1}
          max={720}
          value={hours}
          onChange={(event) => setHours(Math.max(1, Math.min(720, Number(event.target.value) || 1)))}
        />
      </div>
      <div className="field">
        <label className="field-label">Scenarios</label>
        <div className="stack-sm" style={{ maxHeight: 300, overflowY: 'auto' }}>
          {scenarios.map((scenario) => (
            <label key={scenario.id} className="row small" style={{ gap: 9, alignItems: 'flex-start' }}>
              <input
                type="checkbox"
                checked={selected.includes(scenario.id)}
                onChange={(event) =>
                  setSelected((current) => (event.target.checked ? [...current, scenario.id] : current.filter((entry) => entry !== scenario.id)))
                }
              />
              <span>
                <span className="cell-strong">{scenario.name}</span>
                <span className="xsmall dim" style={{ display: 'block' }}>{scenario.description}</span>
              </span>
            </label>
          ))}
        </div>
        <div className="field-help">Leave all unchecked to run every scenario.</div>
      </div>
    </Modal>
  );
}

function HuntResultModal({
  id,
  onClose,
  onTriage,
  onAnalyze,
  canTriage,
  canAnalyze,
  busy,
}: {
  id: string;
  onClose: () => void;
  onTriage: (status: string, comment?: string) => void;
  onAnalyze: () => void;
  canTriage: boolean;
  canAnalyze: boolean;
  busy: boolean;
}) {
  const [comment, setComment] = useState('');
  const query = useQuery({
    queryKey: ['hunt-result', id],
    queryFn: () => api.get<HuntResult & { campaign?: HuntCampaign; aiAnalysis?: Record<string, any> }>(`/hunting/results/${id}`),
  });

  return (
    <Modal wide title="Hunting result" subtitle={query.data?.scenarioName ?? query.data?.scenarioId} onClose={onClose}>
      {query.isLoading ? (
        <LoadingBlock rows={6} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : query.data ? (
        <div className="stack">
          <div className="row">
            <SeverityBadge value={query.data.severity} />
            <Badge value={query.data.status} />
            <Badge value={query.data.classification} />
            <span className="xsmall dim">{formatDate(query.data.createdAt)}</span>
          </div>
          <div>
            <h4 style={{ fontSize: 15, marginBottom: 4 }}>{query.data.title}</h4>
            <p className="small muted" style={{ whiteSpace: 'pre-wrap' }}>{query.data.description}</p>
          </div>
          <DefinitionList
            rows={[
              { label: 'Asset', value: query.data.assetHostname ?? '—' },
              { label: 'Source IP', value: query.data.sourceIp ?? '—' },
              { label: 'Matched events', value: query.data.eventCount ?? query.data.matchedEvents?.length ?? 0 },
              { label: 'Scenario', value: query.data.scenarioId },
            ]}
          />
          {query.data.matchedEvents ? (
            <div>
              <div className="field-label">Matched events</div>
              <JsonView value={query.data.matchedEvents} maxHeight={240} />
            </div>
          ) : null}

          {query.data.aiAnalysis ? (
            <div>
              <div className="field-label">Dolphin assessment</div>
              <JsonView value={query.data.aiAnalysis.output ?? query.data.aiAnalysis} maxHeight={240} />
            </div>
          ) : null}

          {canTriage ? (
            <div>
              <div className="field-label">Triage</div>
              <textarea className="textarea" value={comment} onChange={(event) => setComment(event.target.value)} placeholder="Reasoning for the decision…" />
              <div className="row mt-8">
                {['triaged', 'dismissed', 'escalated', 'confirmed'].map((status) => (
                  <button key={status} className="btn btn-sm" disabled={busy} onClick={() => onTriage(status, comment || undefined)}>
                    {titleCase(status)}
                  </button>
                ))}
                {canAnalyze ? (
                  <button className="btn btn-sm btn-primary" disabled={busy} onClick={onAnalyze}>
                    {busy ? <span className="spinner" /> : <BrainCircuit size={14} />} Analyze
                  </button>
                ) : null}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}
