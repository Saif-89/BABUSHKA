import { useDeferredValue, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CloudDownload, ExternalLink, Radar, Search } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { IntelIndicator, Paginated } from '../lib/types';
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
  Stat,
  Tabs,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface IntelStats {
  total: number;
  active: number;
  expired: number;
  byType: Array<{ type: string; count: number }>;
  topTags: Array<{ tag: string; count: number }>;
  sources: Array<{ key: string; status: { state: string; message?: string; lastSuccessAt?: string }; enabled: boolean; configured: boolean }>;
}

const observableTypes = ['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5', 'email', 'cve'];

export function IntelPage() {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'indicators' | 'lookup'>('indicators');
  const [page, setPage] = useState(1);
  const [type, setType] = useState('');
  const [active, setActive] = useState('true');
  const [minConfidence, setMinConfidence] = useState('');
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [selected, setSelected] = useState<IntelIndicator | null>(null);
  const [syncBusy, setSyncBusy] = useState<string | null>(null);

  const stats = useQuery({
    queryKey: ['intel-stats'],
    queryFn: () => api.get<IntelStats>('/intel/stats'),
  });

  const list = useQuery({
    queryKey: ['intel', { page, type, active, minConfidence, search: deferredSearch }],
    queryFn: () =>
      api.get<Paginated<IntelIndicator>>('/intel', {
        page,
        pageSize: 25,
        type: type || undefined,
        active: active || undefined,
        minConfidence: minConfidence || undefined,
        search: deferredSearch || undefined,
      }),
    placeholderData: (previous) => previous,
  });

  const sync = useMutation({
    mutationFn: (source: 'otx' | 'taxii') => api.post<{ fetched: number; normalized: number; skipped: number; errors: string[] }>(`/intel/sync/${source}`, {}),
    onMutate: (source) => setSyncBusy(source),
    onSuccess: (result, source) => {
      toast.success(`${source.toUpperCase()} sync: ${result.fetched} fetched, ${result.normalized} normalised, ${result.skipped} skipped.`);
      if (result.errors.length > 0) toast.error(`${result.errors.length} error(s) during sync: ${result.errors[0]}`);
      void queryClient.invalidateQueries({ queryKey: ['intel'] });
      void queryClient.invalidateQueries({ queryKey: ['intel-stats'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
    onSettled: () => setSyncBusy(null),
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Threat intelligence</h1>
          <p className="page-desc">
            Shared indicator store used by both workflows. Every record keeps its source, first/last seen, confidence basis and
            freshness; expired indicators are retained but never match.
          </p>
        </div>
        <div className="page-actions">
          {can('intel:sync') ? (
            <>
              <button className="btn" onClick={() => sync.mutate('otx')} disabled={syncBusy !== null}>
                {syncBusy === 'otx' ? <span className="spinner" /> : <CloudDownload size={15} />} Sync OTX
              </button>
              <button className="btn" onClick={() => sync.mutate('taxii')} disabled={syncBusy !== null}>
                {syncBusy === 'taxii' ? <span className="spinner" /> : <CloudDownload size={15} />} Sync TAXII
              </button>
            </>
          ) : null}
        </div>
      </div>

      <div className="grid grid-4">
        <Stat label="Indicators" value={stats.data?.total ?? '—'} icon={<Radar size={18} />} />
        <Stat label="Active" value={stats.data?.active ?? '—'} tone="success" />
        <Stat label="Expired still stored" value={stats.data?.expired ?? '—'} />
        <Stat label="Types" value={stats.data?.byType.length ?? '—'} />
      </div>

      <div className="grid grid-2">
        {stats.data?.sources.map((source) => (
          <Card key={source.key}>
            <div className="card-body">
              <div className="row-between">
                <div>
                  <div className="cell-strong">{source.key.toUpperCase()}</div>
                  <div className="xsmall dim">
                    {source.configured ? 'configured' : 'missing credentials'} · last success {timeAgo(source.status.lastSuccessAt)}
                  </div>
                </div>
                <Badge value={source.enabled ? source.status.state : 'disabled'} />
              </div>
              {source.status.message ? <div className="xsmall dim mt-8">{source.status.message}</div> : null}
            </div>
          </Card>
        ))}
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'indicators', label: 'Indicator store' },
          { id: 'lookup', label: 'Lookup & external check' },
        ]}
      />

      {tab === 'indicators' ? (
        <Card>
          <div className="card-body">
            <div className="filter-bar">
              <div className="search-box">
                <Search />
                <input className="input" placeholder="Search indicator value…" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} />
              </div>
              <select className="select" value={type} onChange={(event) => { setType(event.target.value); setPage(1); }}>
                <option value="">All types</option>
                {observableTypes.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
              <select className="select" value={active} onChange={(event) => { setActive(event.target.value); setPage(1); }}>
                <option value="">All</option>
                <option value="true">Active only</option>
                <option value="false">Inactive only</option>
              </select>
              <select className="select" value={minConfidence} onChange={(event) => { setMinConfidence(event.target.value); setPage(1); }}>
                <option value="">Any confidence</option>
                <option value="80">≥ 80</option>
                <option value="60">≥ 60</option>
                <option value="40">≥ 40</option>
              </select>
            </div>
          </div>
          <div className="table-wrap">
            {list.isLoading ? (
              <LoadingBlock rows={8} />
            ) : list.isError ? (
              <ErrorState message={errorMessage(list.error)} onRetry={() => void list.refetch()} />
            ) : (list.data?.items.length ?? 0) === 0 ? (
              <EmptyState
                title="No indicators"
                description="Configure OTX and/or TAXII and run a sync. Ingestion never fabricates indicators to make the page look populated."
              />
            ) : (
              <table className="data">
                <thead><tr><th>Type</th><th>Value</th><th>Confidence</th><th>Sources</th><th>Last seen</th><th>Expires</th><th>Active</th></tr></thead>
                <tbody>
                  {list.data?.items.map((indicator) => (
                    <tr key={indicator._id} className="clickable" onClick={() => setSelected(indicator)}>
                      <td><Badge value={indicator.type} /></td>
                      <td className="cell-mono">{indicator.value}</td>
                      <td className="mono small">{indicator.confidence}</td>
                      <td className="cell-muted small">{indicator.sources?.map((source) => source.source).filter(Boolean).join(', ') || '—'}</td>
                      <td className="cell-muted small">{timeAgo(indicator.lastSeen)}</td>
                      <td className="cell-muted small">{indicator.expiresAt ? formatDate(indicator.expiresAt) : 'no expiry'}</td>
                      <td><Badge value={indicator.active ? 'connected' : 'disabled'} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {list.data ? <Pagination page={page} pageSize={25} total={list.data.total} onPage={setPage} /> : null}
        </Card>
      ) : null}

      {tab === 'lookup' ? <LookupPanel canSync={can('intel:sync')} /> : null}

      {selected ? (
        <IndicatorModal
          indicator={selected}
          canEdit={can('intel:sync')}
          onClose={() => setSelected(null)}
          onToggled={() => {
            void queryClient.invalidateQueries({ queryKey: ['intel'] });
            void queryClient.invalidateQueries({ queryKey: ['intel-stats'] });
            setSelected(null);
          }}
        />
      ) : null}
    </div>
  );
}

function LookupPanel({ canSync }: { canSync: boolean }) {
  const toast = useToast();
  const [type, setType] = useState('ipv4');
  const [values, setValues] = useState('');
  const [matches, setMatches] = useState<Array<Record<string, any>> | null>(null);
  const [external, setExternal] = useState<Record<string, any> | null>(null);

  const parse = () =>
    values
      .split(/[\n,;]+/)
      .map((value) => value.trim())
      .filter(Boolean)
      .slice(0, 200)
      .map((value) => ({ type, value }));

  const lookup = useMutation({
    mutationFn: () => api.post<{ matches: Array<Record<string, any>>; checked: number }>('/intel/lookup', { observables: parse() }),
    onSuccess: (result) => {
      setMatches(result.matches);
      setExternal(null);
      toast.success(`Checked ${result.checked} observable(s); ${result.matches.length} matched.`);
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const externalCheck = useMutation({
    mutationFn: () => api.post<Record<string, any>>('/intel/external-check', { observables: parse().slice(0, 10) }),
    onSuccess: (result) => {
      setExternal(result);
      setMatches(null);
      toast.success('External OTX lookup completed.');
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="grid grid-2">
      <Card>
        <CardHead title="Look up observables" subtitle="Checks the local indicator store; no external call" />
        <div className="card-body">
          <div className="field">
            <label className="field-label">Observable type</label>
            <select className="select" value={type} onChange={(event) => setType(event.target.value)}>
              {observableTypes.map((value) => <option key={value} value={value}>{value}</option>)}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Values (one per line)</label>
            <textarea className="textarea" value={values} onChange={(event) => setValues(event.target.value)} placeholder={'198.51.100.7\nevil.example.com'} />
          </div>
          <div className="row">
            <button className="btn btn-primary" onClick={() => lookup.mutate()} disabled={lookup.isPending || !values.trim()}>
              {lookup.isPending ? <span className="spinner" /> : <Search size={15} />} Lookup
            </button>
            {canSync ? (
              <button className="btn" onClick={() => externalCheck.mutate()} disabled={externalCheck.isPending || !values.trim()}>
                {externalCheck.isPending ? <span className="spinner" /> : <ExternalLink size={15} />} External OTX check
              </button>
            ) : null}
          </div>
          <div className="field-help mt-8">
            External checks are explicit, limited to 10 observables per request and recorded in the audit log. Avoid sharing
            sensitive internal identifiers with third parties.
          </div>
        </div>
      </Card>

      <Card>
        <CardHead title="Result" />
        <div className="card-body">
          {matches === null && external === null ? (
            <EmptyState title="No lookup yet" description="Results appear here. A miss only means no active indicator matched." />
          ) : matches ? (
            matches.length === 0 ? (
              <div className="alert alert-success">No active indicator matched the supplied observables.</div>
            ) : (
              <div className="stack-sm">
                {matches.map((match, index) => (
                  <div key={index} className="row-between" style={{ borderBottom: '1px solid var(--border)', paddingBottom: 8 }}>
                    <div>
                      <div className="mono small">{match.value}</div>
                      <div className="xsmall dim">{match.sources?.map((source: Record<string, string>) => source.source).join(', ')}</div>
                    </div>
                    <div className="row">
                      <Badge value={match.type} />
                      <span className="mono small">{match.confidence}</span>
                    </div>
                  </div>
                ))}
              </div>
            )
          ) : (
            <JsonView value={external} />
          )}
        </div>
      </Card>
    </div>
  );
}

function IndicatorModal({
  indicator,
  canEdit,
  onClose,
  onToggled,
}: {
  indicator: IntelIndicator;
  canEdit: boolean;
  onClose: () => void;
  onToggled: () => void;
}) {
  const toast = useToast();
  const toggle = useMutation({
    mutationFn: () => api.patch(`/intel/${encodeURIComponent(indicator.indicatorId)}`, { active: !indicator.active, reason: 'Operator suppression from UI' }),
    onSuccess: () => {
      toast.success(`Indicator ${indicator.active ? 'suppressed' : 'reactivated'}.`);
      onToggled();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <Modal
      wide
      title={indicator.value}
      subtitle={`${indicator.type} · ${indicator.indicatorId}`}
      onClose={onClose}
      footer={
        canEdit ? (
          <button className={`btn ${indicator.active ? 'btn-danger' : 'btn-success'}`} onClick={() => toggle.mutate()} disabled={toggle.isPending}>
            {indicator.active ? 'Suppress indicator' : 'Reactivate indicator'}
          </button>
        ) : undefined
      }
    >
      <DefinitionList
        rows={[
          { label: 'Type', value: indicator.type },
          { label: 'Confidence', value: `${indicator.confidence} (${indicator.confidenceBasis ?? 'n/a'})` },
          { label: 'First seen', value: formatDate(indicator.firstSeen) },
          { label: 'Last seen', value: formatDate(indicator.lastSeen) },
          { label: 'Expires', value: indicator.expiresAt ? formatDate(indicator.expiresAt) : 'no expiry' },
          { label: 'Active', value: <Badge value={indicator.active ? 'connected' : 'disabled'} /> },
          { label: 'Tags', value: indicator.tags?.join(', ') || '—' },
          { label: 'Malware', value: indicator.malwareFamilies?.join(', ') || '—' },
          { label: 'Campaigns', value: indicator.campaigns?.join(', ') || '—' },
          { label: 'Reference', value: indicator.reference ?? '—' },
        ]}
      />
      <div className="section-title mt-16">Source provenance</div>
      <JsonView value={indicator.sources ?? []} maxHeight={260} />
    </Modal>
  );
}
