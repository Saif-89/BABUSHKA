import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { FileCheck2, ShieldAlert } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { AuditRow, Paginated } from '../lib/types';
import { formatDate, titleCase } from '../lib/format';
import { Badge, Card, CardHead, EmptyState, ErrorState, JsonView, LoadingBlock, Modal, Pagination } from '../components/ui';

interface AuditResponse extends Paginated<AuditRow> {
  integrity: { chainEnabled: boolean; valid: boolean; checked: number; brokenAt?: number; reason?: string };
}

export function AuditPage() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState('');
  const [outcome, setOutcome] = useState('');
  const [actor, setActor] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [selected, setSelected] = useState<AuditRow | null>(null);

  const query = useQuery({
    queryKey: ['audit', { page, action, outcome, actor, from, to }],
    queryFn: () =>
      api.get<AuditResponse>('/audit', {
        page,
        pageSize: 50,
        action: action || undefined,
        outcome: outcome || undefined,
        actor: actor || undefined,
        from: from ? new Date(from).toISOString() : undefined,
        to: to ? new Date(to).toISOString() : undefined,
      }),
    placeholderData: (previous) => previous,
  });

  const integrity = query.data?.integrity;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Audit log</h1>
          <p className="page-desc">
            Append-only, hash-chained record of authentication, configuration changes, approvals, executions and verification.
            Integrity is re-verified on each page load.
          </p>
        </div>
      </div>

      <Card>
        <div className="card-body">
          <div className="row-between">
            <div className="row">
              <span className="small muted">Hash chain</span>
              {integrity ? (
                integrity.valid ? (
                  <Badge value="verified" />
                ) : (
                  <Badge value="failed" />
                )
              ) : (
                <Badge value="unknown" />
              )}
            </div>
            <span className="xsmall dim">
              {integrity
                ? `${integrity.checked} entries checked${integrity.brokenAt ? ` · broken at sequence ${integrity.brokenAt}` : ''}`
                : '—'}
            </span>
          </div>
          {integrity && !integrity.valid ? (
            <div className="alert alert-danger mt-16">
              <ShieldAlert size={16} />
              <span>
                Audit chain verification failed: {integrity.reason ?? 'unknown reason'}. Investigate database tampering or
                application-key changes immediately.
              </span>
            </div>
          ) : null}
          {integrity && integrity.valid && integrity.chainEnabled ? (
            <div className="alert alert-success mt-16">
              <FileCheck2 size={16} />
              <span>Every stored audit entry matches the expected hash chain. No gaps or tampering detected.</span>
            </div>
          ) : null}
        </div>
      </Card>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <input className="input" placeholder="Action prefix, e.g. remediation." value={action} onChange={(event) => { setAction(event.target.value); setPage(1); }} />
            <input className="input" placeholder="Actor email or label" value={actor} onChange={(event) => { setActor(event.target.value); setPage(1); }} />
            <select className="select" value={outcome} onChange={(event) => { setOutcome(event.target.value); setPage(1); }}>
              <option value="">All outcomes</option>
              {['success', 'failure', 'denied'].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
            </select>
            <input className="input" type="datetime-local" value={from} onChange={(event) => { setFrom(event.target.value); setPage(1); }} />
            <input className="input" type="datetime-local" value={to} onChange={(event) => { setTo(event.target.value); setPage(1); }} />
          </div>
        </div>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={8} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState title="No audit entries match" description="Audit records are written for every authentication and state-changing API call." />
          ) : (
            <table className="data">
              <thead><tr><th>Seq</th><th>Time</th><th>Action</th><th>Actor</th><th>Resource</th><th>Outcome</th><th>IP</th></tr></thead>
              <tbody>
                {query.data?.items.map((entry) => (
                  <tr key={entry._id} className="clickable" onClick={() => setSelected(entry)}>
                    <td className="mono small">{entry.seq}</td>
                    <td className="cell-muted small" title={formatDate(entry.at)}>{formatDate(entry.at)}</td>
                    <td className="cell-strong small">{entry.action}</td>
                    <td className="cell-muted small">{entry.actor?.email ?? entry.actor?.label ?? entry.actor?.type ?? '—'}</td>
                    <td className="cell-muted small">{entry.resource ? `${entry.resource.type}:${entry.resource.id ?? entry.resource.name ?? ''}` : '—'}</td>
                    <td><Badge value={entry.outcome} /></td>
                    <td className="cell-mono xsmall">{entry.ip ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {query.data ? <Pagination page={page} pageSize={50} total={query.data.total} onPage={setPage} /> : null}
      </Card>

      {selected ? (
        <Modal title={`Audit entry #${selected.seq}`} subtitle={selected.action} onClose={() => setSelected(null)} wide>
          <div className="stack">
            <JsonView value={selected} maxHeight={480} />
          </div>
        </Modal>
      ) : null}
    </div>
  );
}
