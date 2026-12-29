import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, errorMessage } from '../lib/api';
import type { Paginated, WorkflowExecutionRow } from '../lib/types';
import { duration, formatDate, timeAgo, titleCase } from '../lib/format';
import { Badge, Card, CardHead, EmptyState, ErrorState, LoadingBlock, Pagination } from '../components/ui';

export function WorkflowsPage() {
  const [page, setPage] = useState(1);
  const [provider, setProvider] = useState('');
  const [status, setStatus] = useState('');

  const query = useQuery({
    queryKey: ['workflows', { page, provider, status }],
    queryFn: () =>
      api.get<Paginated<WorkflowExecutionRow>>('/workflows', {
        page,
        pageSize: 25,
        provider: provider || undefined,
        status: status || undefined,
      }),
    placeholderData: (previous) => previous,
    refetchInterval: 20_000,
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Workflow executions</h1>
          <p className="page-desc">
            Orchestration ledger for Shuffle and Tracecat calls plus internal jobs. Failures remain visible; a workflow is never
            reported successful because a request was merely queued.
          </p>
        </div>
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <select className="select" value={provider} onChange={(event) => { setProvider(event.target.value); setPage(1); }}>
              <option value="">All providers</option>
              {['shuffle', 'tracecat', 'babushka'].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
            </select>
            <select className="select" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}>
              <option value="">All statuses</option>
              {['queued', 'running', 'succeeded', 'failed', 'skipped', 'pending_callback'].map((value) => (
                <option key={value} value={value}>{titleCase(value)}</option>
              ))}
            </select>
          </div>
        </div>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={7} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState title="No workflow executions" description="Entries appear when a reactive policy dispatches Shuffle or Tracecat, or when an internal job runs." />
          ) : (
            <table className="data">
              <thead><tr><th>Workflow</th><th>Provider</th><th>Status</th><th>Related</th><th>Started</th><th>Duration</th><th>Error</th></tr></thead>
              <tbody>
                {query.data?.items.map((row) => (
                  <tr key={row._id}>
                    <td>
                      <div className="cell-strong small">{row.workflowKey}</div>
                      <div className="xsmall dim mono">{row.executionId ?? row._id}</div>
                    </td>
                    <td className="cell-muted small">{row.provider}</td>
                    <td><Badge value={row.status} /></td>
                    <td className="cell-muted small">{row.relatedType ? `${row.relatedType}:${row.relatedId}` : '—'}</td>
                    <td className="cell-muted small" title={formatDate(row.startedAt ?? row.createdAt)}>{timeAgo(row.startedAt ?? row.createdAt)}</td>
                    <td className="cell-muted small">{duration(row.durationMs)}</td>
                    <td className="cell-muted small cell-truncate">{row.error ?? '—'}</td>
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
