import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Play, ScanLine } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { AssessmentRow, Paginated } from '../lib/types';
import { duration, formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  DefinitionList,
  EmptyState,
  ErrorState,
  LoadingBlock,
  Modal,
  Pagination,
  SeverityBadge,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface SourcesResponse {
  sources: Array<{ id: string; name: string; requires: string; available: boolean }>;
  wazuhVulnerabilityDetection: string;
}

export function AssessmentsPage() {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const [runOpen, setRunOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const sources = useQuery({
    queryKey: ['assessment-sources'],
    queryFn: () => api.get<SourcesResponse>('/assessments/sources'),
  });

  const list = useQuery({
    queryKey: ['assessments', { page, status }],
    queryFn: () => api.get<Paginated<AssessmentRow>>('/assessments', { page, pageSize: 20, status: status || undefined }),
    placeholderData: (previous) => previous,
    refetchInterval: 20_000,
  });

  const run = useMutation({
    mutationFn: (body: { sources?: string[] }) => api.post<{ runId: string; sources: string[] }>('/assessments/run', body),
    onSuccess: (result) => {
      setRunOpen(false);
      toast.success(`Assessment ${result.runId} queued with ${result.sources.length} source(s).`);
      void queryClient.invalidateQueries({ queryKey: ['assessments'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Assessments</h1>
          <p className="page-desc">
            Proactive posture collection from Wazuh vulnerability detection, SCA, Lynis and OpenSCAP. A source that is disabled
            or unconfigured is reported as unavailable — never replaced with synthetic results.
          </p>
        </div>
        <div className="page-actions">
          {can('assessments:run') ? (
            <button className="btn btn-primary" onClick={() => setRunOpen(true)}>
              <Play size={15} /> Run assessment
            </button>
          ) : null}
        </div>
      </div>

      <Card>
        <CardHead title="Assessment sources" subtitle="Availability is derived from live integration configuration" />
        <div className="card-body">
          {sources.isLoading ? (
            <LoadingBlock rows={3} />
          ) : sources.isError ? (
            <ErrorState message={errorMessage(sources.error)} onRetry={() => void sources.refetch()} />
          ) : (
            <div className="grid grid-2">
              {sources.data?.sources.map((source) => (
                <div key={source.id} className="row-between" style={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 9, padding: '11px 13px' }}>
                  <div>
                    <div className="small cell-strong">{source.name}</div>
                    <div className="xsmall dim">requires {source.requires}</div>
                  </div>
                  <Badge value={source.available ? 'connected' : 'configuration_incomplete'} />
                </div>
              ))}
            </div>
          )}
          {sources.data ? (
            <div className="alert alert-info mt-16">
              <ScanLine size={16} />
              <span>{sources.data.wazuhVulnerabilityDetection}</span>
            </div>
          ) : null}
        </div>
      </Card>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <select className="select" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}>
              <option value="">All statuses</option>
              {['queued', 'running', 'completed', 'partial', 'failed'].map((value) => (
                <option key={value} value={value}>{titleCase(value)}</option>
              ))}
            </select>
          </div>
        </div>
        <div className="table-wrap">
          {list.isLoading ? (
            <LoadingBlock rows={7} />
          ) : list.isError ? (
            <ErrorState message={errorMessage(list.error)} onRetry={() => void list.refetch()} />
          ) : (list.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              title="No assessments have run"
              description="Trigger a manual assessment, or wait for the scheduled proactive workflow. Honest coverage requires at least one configured source."
              action={can('assessments:run') ? <button className="btn btn-sm" onClick={() => setRunOpen(true)}>Run assessment</button> : undefined}
            />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Run</th><th>Status</th><th>Sources</th><th>Findings</th><th>Assets</th><th>Started</th><th>Duration</th></tr>
              </thead>
              <tbody>
                {list.data?.items.map((assessment) => (
                  <tr key={assessment._id} className="clickable" onClick={() => setSelectedId(assessment._id)}>
                    <td className="cell-mono small">{assessment.runId}</td>
                    <td><Badge value={assessment.status} /></td>
                    <td className="cell-muted small">{assessment.sources.join(', ')}</td>
                    <td className="mono small">{assessment.stats?.findingsCreated ?? 0}</td>
                    <td className="mono small">{assessment.stats?.assetsScanned ?? 0}</td>
                    <td className="cell-muted small">{timeAgo(assessment.startedAt)}</td>
                    <td className="cell-muted small">{duration(assessment.durationMs)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {list.data ? <Pagination page={page} pageSize={20} total={list.data.total} onPage={setPage} /> : null}
      </Card>

      {runOpen ? (
        <RunAssessmentModal
          sources={sources.data?.sources ?? []}
          busy={run.isPending}
          onClose={() => setRunOpen(false)}
          onSubmit={(selected) => run.mutate({ sources: selected.length > 0 ? selected : undefined })}
        />
      ) : null}

      {selectedId ? <AssessmentDetailModal id={selectedId} onClose={() => setSelectedId(null)} /> : null}
    </div>
  );
}

function RunAssessmentModal({
  sources,
  onClose,
  onSubmit,
  busy,
}: {
  sources: SourcesResponse['sources'];
  onClose: () => void;
  onSubmit: (sources: string[]) => void;
  busy: boolean;
}) {
  const available = sources.filter((source) => source.available);
  const [selected, setSelected] = useState<string[]>(available.map((source) => source.id));

  return (
    <Modal
      title="Run a proactive assessment"
      subtitle="Only configured sources are executed. The run is queued and processed by the platform worker."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={() => onSubmit(selected)} disabled={busy || selected.length === 0}>
            {busy ? <span className="spinner" /> : <Play size={15} />} Queue assessment
          </button>
        </>
      }
    >
      {available.length === 0 ? (
        <div className="alert alert-danger">
          <AlertTriangle size={16} />
          <span>No assessment source is available. Configure Wazuh (and optionally Lynis/OpenSCAP with the executor) before running.</span>
        </div>
      ) : (
        <div className="stack-sm">
          {sources.map((source) => (
            <label key={source.id} className="row small" style={{ gap: 9, opacity: source.available ? 1 : 0.45 }}>
              <input
                type="checkbox"
                disabled={!source.available}
                checked={selected.includes(source.id)}
                onChange={(event) =>
                  setSelected((current) =>
                    event.target.checked ? [...current, source.id] : current.filter((entry) => entry !== source.id),
                  )
                }
              />
              {source.name}
              {!source.available ? <span className="xsmall dim">· unavailable</span> : null}
            </label>
          ))}
        </div>
      )}
    </Modal>
  );
}

function AssessmentDetailModal({ id, onClose }: { id: string; onClose: () => void }) {
  const [tab, setTab] = useState<'summary' | 'assets' | 'findings'>('summary');
  const query = useQuery({
    queryKey: ['assessment', id],
    queryFn: () => api.get<AssessmentRow>(`/assessments/${id}`),
  });

  return (
    <Modal wide title="Assessment run" subtitle={id} onClose={onClose}>
      {query.isLoading ? (
        <LoadingBlock rows={6} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : query.data ? (
        <div>
          <div className="row" style={{ marginBottom: 12 }}>
            <Badge value={query.data.status} />
            <span className="small dim">{query.data.runId}</span>
            <span className="small dim">· {formatDate(query.data.startedAt)}</span>
          </div>
          <Tabs
            active={tab}
            onChange={setTab}
            tabs={[
              { id: 'summary', label: 'Summary' },
              { id: 'assets', label: 'Assets', count: query.data.assets?.length },
              { id: 'findings', label: 'Findings', count: query.data.findings?.length },
            ]}
          />
          {tab === 'summary' ? (
            <DefinitionList
              rows={[
                { label: 'Trigger', value: titleCase(query.data.trigger) },
                { label: 'Sources', value: query.data.sources.join(', ') },
                { label: 'Assets scanned', value: query.data.stats?.assetsScanned ?? 0 },
                { label: 'Assets failed', value: query.data.stats?.assetsFailed ?? 0 },
                { label: 'Findings created', value: query.data.stats?.findingsCreated ?? 0 },
                { label: 'Findings updated', value: query.data.stats?.findingsUpdated ?? 0 },
                { label: 'Findings resolved', value: query.data.stats?.findingsResolved ?? 0 },
                { label: 'Duration', value: duration(query.data.durationMs) },
                { label: 'Finished', value: formatDate(query.data.finishedAt) },
              ]}
            />
          ) : null}
          {tab === 'assets' ? (
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>Asset</th><th>Status</th><th>Created</th><th>Updated</th><th>Error</th></tr></thead>
                <tbody>
                  {(query.data.assets ?? []).map((asset, index) => {
                    const row = asset as Record<string, any>;
                    return (
                      <tr key={index}>
                        <td className="cell-strong">{row.hostname ?? row.assetId}</td>
                        <td><Badge value={row.status} /></td>
                        <td className="mono small">{row.findingsCreated ?? 0}</td>
                        <td className="mono small">{row.findingsUpdated ?? 0}</td>
                        <td className="cell-muted small">{row.error ?? '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
          {tab === 'findings' ? (
            <div className="table-wrap" style={{ maxHeight: 420, overflowY: 'auto' }}>
              <table className="data">
                <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>Status</th></tr></thead>
                <tbody>
                  {(query.data.findings ?? []).map((finding) => (
                    <tr key={finding._id}>
                      <td><SeverityBadge value={finding.severity} /></td>
                      <td className="cell-strong">{finding.title}</td>
                      <td className="cell-muted small">{titleCase(finding.category)}</td>
                      <td><Badge value={finding.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}
