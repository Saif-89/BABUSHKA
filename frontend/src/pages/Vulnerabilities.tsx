import { useDeferredValue, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ExternalLink, Play, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { VulnerabilityItem, VulnerabilityLastScan, VulnerabilityListResponse, VulnerabilitySummary } from '../lib/types';
import { duration, formatDate, timeAgo, titleCase } from '../lib/format';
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
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface VulnObserved {
  package?: string;
  installedVersion?: string;
  ecosystem?: string;
  osvId?: string;
  aliases?: string[];
  severitySource?: string;
  fixedVersions?: string[];
  published?: string;
}

function observedOf(item: VulnerabilityItem): VulnObserved {
  return (item.evidence?.[0]?.observed ?? {}) as VulnObserved;
}

const severities = ['critical', 'high', 'medium', 'low', 'informational'];
const openStatusValue = 'open,reopened,acknowledged,remediation_pending';

export function VulnerabilitiesPage() {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState(openStatusValue);
  const [source, setSource] = useState('');
  const [assetId, setAssetId] = useState('');
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [selected, setSelected] = useState<VulnerabilityItem | null>(null);

  const query = useQuery({
    queryKey: ['vulnerabilities', { page, severity, status, source, assetId, search: deferredSearch }],
    queryFn: () =>
      api.get<VulnerabilityListResponse>('/vulnerabilities', {
        page,
        pageSize: 25,
        severity: severity || undefined,
        status: status || undefined,
        source: source || undefined,
        assetId: assetId || undefined,
        search: deferredSearch || undefined,
      }),
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  });

  const scan = useMutation({
    mutationFn: () => api.post<{ runId: string; assessmentId?: string; message?: string }>('/vulnerabilities/scan'),
    onSuccess: (result) => {
      toast.success(result.message ?? `OSV vulnerability scan ${result.runId} queued.`);
      const refresh = () => {
        void queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] });
        void queryClient.invalidateQueries({ queryKey: ['assessments'] });
        void queryClient.invalidateQueries({ queryKey: ['findings-summary'] });
      };
      window.setTimeout(refresh, 3_000);
      window.setTimeout(refresh, 8_000);
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const summary = query.data?.summary;
  const open = summary?.open;
  const resolved = summary?.byStatus.find((entry) => entry.status === 'resolved')?.count ?? 0;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Vulnerabilities</h1>
          <p className="page-desc">
            Package vulnerabilities discovered by an OSV.dev scan of each endpoint's installed package inventory. Findings are
            deduplicated per asset, package and advisory; fixed packages drop out of the open list while resolved history is
            retained.
          </p>
        </div>
        <div className="page-actions">
          {can('assessments:run') ? (
            <button className="btn btn-primary" onClick={() => scan.mutate()} disabled={scan.isPending}>
              {scan.isPending ? <span className="spinner" /> : <Play size={15} />} Run OSV scan
            </button>
          ) : null}
        </div>
      </div>

      <div className="alert alert-info">
        <ShieldAlert size={16} />
        <span>
          <strong>Honest source coverage.</strong> OSV.dev is the vulnerability source in this lab. Wazuh vulnerability detection
          is disabled because the lab has no vulnerability-detection feed, so the scan reports Wazuh manager as skipped instead
          of estimating or inventing results.
        </span>
      </div>

      <div className="grid grid-4">
        <Stat
          label="Open vulnerabilities"
          value={open?.total ?? '—'}
          hint={`${resolved} resolved finding(s) kept in history`}
          tone={(open?.critical ?? 0) + (open?.high ?? 0) > 0 ? 'critical' : undefined}
        />
        <Stat label="Critical + high" value={open ? open.critical + open.high : '—'} tone={(open?.critical ?? 0) + (open?.high ?? 0) > 0 ? 'high' : undefined} />
        <Stat label="Medium" value={open?.medium ?? '—'} tone="medium" />
        <Stat label="Low" value={open?.low ?? '—'} tone="low" />
      </div>

      <Card>
        <div className="card-body">
          <div className="filter-bar">
            <div className="search-box">
              <Search />
              <input
                className="input"
                placeholder="Search CVE, package, advisory, host…"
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
              <option value={openStatusValue}>Open</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive,accepted_risk">False positive / risk accepted</option>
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
            <select
              className="select"
              value={assetId}
              onChange={(event) => {
                setAssetId(event.target.value);
                setPage(1);
              }}
            >
              <option value="">All assets</option>
              {(summary?.byAsset ?? []).map((asset) => (
                <option key={asset.assetId} value={asset.assetId}>
                  {asset.hostname ?? asset.assetId}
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
              <option value="osv">osv</option>
              <option value="wazuh-vulnerability">wazuh-vulnerability</option>
            </select>
            <button className="btn btn-sm" onClick={() => void query.refetch()} disabled={query.isFetching}>
              {query.isFetching ? <span className="spinner" /> : <RefreshCw size={13} />} Refresh
            </button>
          </div>
        </div>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={8} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              title="No vulnerabilities match"
              description="No findings match the current filters. Run an OSV scan, or widen the status and severity filters."
              action={
                can('assessments:run') ? (
                  <button className="btn btn-sm" onClick={() => scan.mutate()} disabled={scan.isPending}>
                    <Play size={13} /> Run OSV scan
                  </button>
                ) : undefined
              }
            />
          ) : (
            <table className="data compact">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Vulnerability</th>
                  <th>Asset</th>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Last detected</th>
                </tr>
              </thead>
              <tbody>
                {query.data?.items.map((item) => {
                  const observed = observedOf(item);
                  return (
                    <tr key={item._id} className="clickable" onClick={() => setSelected(item)}>
                      <td>
                        <SeverityBadge value={item.severity} />
                      </td>
                      <td>
                        <div className="cell-strong cell-truncate">{item.title}</div>
                        <div className="xsmall dim">
                          {item.cve ? <span className="mono">{item.cve}</span> : 'no CVE'}
                          {observed.ecosystem ? ` · ${observed.ecosystem}` : ''}
                        </div>
                      </td>
                      <td className="cell-muted small">{item.assetHostname ?? item.assetId}</td>
                      <td className="cell-muted small">{item.source}</td>
                      <td>
                        <Badge value={item.status} />
                      </td>
                      <td className="cell-muted small" title={formatDate(item.lastDetectedAt)}>
                        {timeAgo(item.lastDetectedAt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
        {query.data ? <Pagination page={page} pageSize={25} total={query.data.total} onPage={setPage} /> : null}
      </Card>

      <div className="grid grid-2-1">
        <LastScanCard summary={summary} />
        <div className="stack">
          <Card>
            <CardHead title="Open findings by asset" subtitle="Open vulnerabilities grouped per managed endpoint" />
            <div className="table-wrap">
              {(summary?.byAsset.length ?? 0) === 0 ? (
                <div className="card-body small dim">No open vulnerabilities on any asset.</div>
              ) : (
                <table className="data">
                  <thead>
                    <tr>
                      <th>Asset</th>
                      <th>Total</th>
                      <th>High+</th>
                      <th>Low</th>
                      <th>Last detected</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary?.byAsset.map((asset) => (
                      <tr key={asset.assetId}>
                        <td>
                          <div className="cell-strong small">{asset.hostname ?? asset.assetId}</div>
                          <div className="xsmall dim mono">{asset.assetId}</div>
                        </td>
                        <td className="mono small">{asset.total}</td>
                        <td className="mono small">{asset.critical + asset.high}</td>
                        <td className="mono small">{asset.low}</td>
                        <td className="cell-muted small" title={formatDate(asset.lastDetectedAt)}>
                          {timeAgo(asset.lastDetectedAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Card>

          <Card>
            <CardHead title="Top advisories across the fleet" subtitle="Most widespread open CVEs" />
            <div className="card-body stack-sm">
              {(summary?.topItems.length ?? 0) === 0 ? (
                <div className="small dim">No open advisories.</div>
              ) : (
                summary?.topItems.map((entry) => (
                  <div key={entry.cve} className="row-between" style={{ gap: 10, alignItems: 'flex-start' }}>
                    <div style={{ minWidth: 0 }}>
                      <div className="mono small cell-strong">{entry.cve}</div>
                      <div className="xsmall dim cell-truncate" title={entry.title}>
                        {entry.title}
                      </div>
                    </div>
                    <Badge value={`${entry.count} host${entry.count === 1 ? '' : 's'}`} className="badge-accent" />
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      </div>

      {selected ? <VulnerabilityDetailModal item={selected} onClose={() => setSelected(null)} /> : null}
    </div>
  );
}

function LastScanCard({ summary }: { summary?: VulnerabilitySummary }) {
  const lastScan: VulnerabilityLastScan | null = summary?.lastScan ?? null;
  if (!lastScan) {
    return (
      <Card>
        <CardHead title="Last OSV scan" subtitle="No OSV scan has been recorded yet" />
        <div className="card-body">
          <EmptyState title="No scan history" description="Run an OSV scan to populate vulnerability findings from the installed package inventory." />
        </div>
      </Card>
    );
  }
  const osv = lastScan.osv ?? [];
  const skipped = osv.filter((entry) => entry.status !== 'ok');
  return (
    <Card>
      <CardHead
        title="Last OSV scan"
        subtitle={`${lastScan.runId ?? '—'} · started ${formatDate(lastScan.startedAt)} · ${duration(lastScan.durationMs)}`}
        actions={<Badge value={lastScan.status} />}
      />
      <div className="card-body stack">
        {skipped.length > 0 ? (
          <div className="alert alert-info small">
            <AlertTriangle size={15} />
            <span>
              {skipped.length} of {osv.length} asset(s) were not scanned by OSV. This is recorded explicitly per asset below;
              no findings are fabricated for skipped assets.
            </span>
          </div>
        ) : null}
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Asset</th>
                <th>Outcome</th>
                <th>Findings</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {osv.length === 0 ? (
                <tr>
                  <td colSpan={4} className="cell-muted small">
                    The scan did not record per-asset OSV outcomes.
                  </td>
                </tr>
              ) : (
                osv.map((entry) => (
                  <tr key={entry.assetId ?? entry.hostname}>
                    <td>
                      <div className="cell-strong small">{entry.hostname ?? entry.assetId ?? '—'}</div>
                      <div className="xsmall dim mono">{entry.assetId ?? '—'}</div>
                    </td>
                    <td>
                      <Badge value={entry.status} />
                    </td>
                    <td className="mono small">{entry.findings ?? 0}</td>
                    <td className="cell-muted small cell-wrap">{entry.error ?? 'Scanned against OSV.dev'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {(lastScan.errors ?? []).length > 0 ? (
          <div className="alert alert-warning small">
            <AlertTriangle size={14} />
            <span>{(lastScan.errors ?? []).join(' · ')}</span>
          </div>
        ) : null}
        {summary?.assets?.length ? (
          <div className="small dim">
            Fleet scan state: {summary.assets.filter((asset) => (asset.open ?? 0) > 0).length} asset(s) with open findings · last
            detection {timeAgo(summary.lastDetectedAt)}.
          </div>
        ) : null}
      </div>
    </Card>
  );
}

function VulnerabilityDetailModal({ item, onClose }: { item: VulnerabilityItem; onClose: () => void }) {
  const observed = observedOf(item);
  const evidence = item.evidence?.[0];
  const fixed = observed.fixedVersions?.length
    ? observed.fixedVersions.join(', ')
    : item.expected || 'No fixed version published';

  return (
    <Modal
      wide
      title={item.title}
      subtitle={`${item.assetHostname ?? item.assetId} · ${item.source} · ${item.cve ?? 'no CVE'}`}
      onClose={onClose}
      footer={
        <>
          <Link className="btn btn-sm" to={`/findings/${item._id}`}>
            Open finding record
          </Link>
          <button className="btn btn-ghost btn-sm" onClick={onClose}>
            Close
          </button>
        </>
      }
    >
      <div className="stack">
        <div className="row" style={{ gap: 8 }}>
          <SeverityBadge value={item.severity} />
          <Badge value={item.status} />
          {item.benchmark ? <span className="xsmall dim">{item.benchmark}</span> : null}
          {item.controlRef ? <span className="xsmall dim mono">{item.controlRef}</span> : null}
        </div>
        <p className="small muted" style={{ whiteSpace: 'pre-wrap' }}>
          {item.description || 'No description was supplied by the advisory.'}
        </p>
        <div className="form-row">
          <div>
            <DefinitionList
              rows={[
                { label: 'CVE', value: <span className="mono">{item.cve ?? '—'}</span> },
                { label: 'Advisory', value: <span className="mono small">{observed.osvId ?? '—'}</span> },
                { label: 'Package', value: <span className="mono small">{observed.package ?? '—'}</span> },
                { label: 'Installed version', value: <span className="mono small">{observed.installedVersion ?? '—'}</span> },
                { label: 'Fixed version', value: <span className="mono small">{fixed}</span> },
                { label: 'Ecosystem', value: observed.ecosystem ?? '—' },
                { label: 'Severity source', value: observed.severitySource ?? '—' },
                { label: 'Published', value: formatDate(observed.published) },
                { label: 'First detected', value: formatDate(item.firstDetectedAt) },
                { label: 'Last detected', value: formatDate(item.lastDetectedAt) },
              ]}
            />
          </div>
          <div className="stack">
            <div>
              <div className="field-label">Source remediation guidance</div>
              <pre className="code-block" style={{ maxHeight: 180, marginTop: 6 }}>
                {item.remediation || 'No remediation guidance was supplied by the source.'}
              </pre>
            </div>
            {evidence?.reference ? (
              <a className="btn btn-sm" href={evidence.reference} target="_blank" rel="noreferrer">
                <ExternalLink size={13} /> Open advisory reference
              </a>
            ) : null}
          </div>
        </div>
        <div>
          <div className="field-label">Expected vs observed</div>
          <div className="form-row mt-8">
            <div>
              <div className="xsmall dim" style={{ marginBottom: 4 }}>
                Expected
              </div>
              <pre className="code-block" style={{ maxHeight: 150 }}>
                {item.expected || 'Not recorded.'}
              </pre>
            </div>
            <div>
              <div className="xsmall dim" style={{ marginBottom: 4 }}>
                Observed
              </div>
              <pre className="code-block" style={{ maxHeight: 150 }}>
                {item.observed || 'Not recorded.'}
              </pre>
            </div>
          </div>
        </div>
        {item.evidence?.length ? (
          <div>
            <div className="field-label">Stored evidence</div>
            <JsonView value={item.evidence} maxHeight={220} />
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
