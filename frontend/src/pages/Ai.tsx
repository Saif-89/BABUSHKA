import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { BrainCircuit, Cpu, ShieldCheck, Sparkles } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { AiAnalysisRow, Paginated } from '../lib/types';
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
  Modal,
  Pagination,
  Stat,
  Tabs,
} from '../components/ui';

interface AiStatus {
  integration: {
    key: string;
    enabled: boolean;
    configured: boolean;
    missing: string[];
    provider?: string;
    model?: string;
    baseUrl?: string;
    status: { state: string; message?: string; lastSuccessAt?: string; lastCheckedAt?: string };
  };
  promptVersion: string;
  autoAnalyze: boolean;
  maxPromptChars: number;
  timeoutMs: number;
  stats: { total: number; completed: number; failed: number; invalid: number; successRate: number | null };
  recent: AiAnalysisRow[];
}

export function AiPage() {
  const [tab, setTab] = useState<'analyses' | 'safety'>('analyses');
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const [selected, setSelected] = useState<string | null>(null);

  const ai = useQuery({
    queryKey: ['ai-status'],
    queryFn: () => api.get<AiStatus>('/ai/status'),
    refetchInterval: 30_000,
  });

  const analyses = useQuery({
    queryKey: ['ai-analyses', { page, status }],
    queryFn: () => api.get<Paginated<AiAnalysisRow>>('/ai/analyses', { page, pageSize: 25, status: status || undefined }),
    placeholderData: (previous) => previous,
  });

  const integration = ai.data?.integration;
  const configured = Boolean(integration?.enabled && integration?.configured);

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Dolphin local AI</h1>
          <p className="page-desc">
            Dolphin analyzes findings and hunt results, and can map a plain-language request to existing read-only hunt
            scenarios. It cannot create arbitrary queries, access pentesting tools, or execute commands.
          </p>
        </div>
        <div className="page-actions">
          <Link to="/hunting" className="btn btn-primary btn-sm">Plan a threat hunt</Link>
          <Link to="/integrations" className="btn btn-sm">Configure Dolphin</Link>
        </div>
      </div>

      <div className="grid grid-4">
        <Stat
          label="Local model"
          value={integration?.model ?? '—'}
          hint={integration?.provider ?? 'no provider configured'}
          icon={<Cpu size={18} />}
        />
        <Stat label="Analyses stored" value={ai.data?.stats.total ?? '—'} icon={<Sparkles size={18} />} />
        <Stat label="Schema-valid rate" value={ai.data?.stats.successRate !== null ? percent(ai.data?.stats.successRate ?? 0) : '—'} tone="success" />
        <Stat label="Invalid model output" value={ai.data?.stats.invalid ?? '—'} tone={(ai.data?.stats.invalid ?? 0) > 0 ? 'medium' : undefined} />
      </div>

      <div className="grid grid-2">
        <Card>
          <CardHead title="Model integration" subtitle="Health is the last recorded check, not an assumption" />
          <div className="card-body">
            <DefinitionList
              rows={[
                { label: 'State', value: <Badge value={integration?.enabled ? integration?.status.state : 'disabled'} /> },
                { label: 'Configured', value: integration?.configured ? 'Yes' : `No — missing: ${integration?.missing.join(', ') || 'fields'}` },
                { label: 'Provider', value: integration?.provider ?? '—' },
                { label: 'Model', value: integration?.model ?? '—' },
                { label: 'Base URL', value: <span className="mono xsmall">{integration?.baseUrl ?? '—'}</span> },
                { label: 'Last success', value: integration?.status.lastSuccessAt ? formatDate(integration.status.lastSuccessAt) : '—' },
                { label: 'Last message', value: integration?.status.message ?? '—' },
              ]}
            />
            {!configured ? (
              <div className="alert alert-warning mt-16">
                <Cpu size={16} />
                <span>
                  Dolphin is not available. Configure the Ollama integration and pull the model on the Ollama host. Analysis
                  requests fail closed; no fallback or canned summary is generated.
                </span>
              </div>
            ) : null}
          </div>
        </Card>

        <Card>
          <CardHead title="Analysis policy" subtitle="Enforced by the API, not by prompt wording" />
          <div className="card-body">
            <DefinitionList
              rows={[
                { label: 'Prompt version', value: <span className="mono">{ai.data?.promptVersion ?? '—'}</span> },
                { label: 'Auto-analysis', value: ai.data?.autoAnalyze ? 'Enabled for new findings' : 'Disabled — manual only' },
                { label: 'Max prompt chars', value: ai.data?.maxPromptChars?.toLocaleString() ?? '—' },
                { label: 'Timeout', value: ai.data ? `${Math.round(ai.data.timeoutMs / 1000)} s` : '—' },
                { label: 'Tool access', value: 'None' },
                { label: 'Arbitrary model tool/network access', value: 'None' },
              ]}
            />
          </div>
        </Card>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'analyses', label: 'Analyses', count: ai.data?.stats.total },
          { id: 'safety', label: 'Safety & provenance' },
        ]}
      />

      {tab === 'analyses' ? (
        <Card>
          <div className="card-body">
            <div className="filter-bar">
              <select className="select" value={status} onChange={(event) => { setStatus(event.target.value); setPage(1); }}>
                <option value="">All statuses</option>
                {['completed', 'failed', 'invalid_output', 'running'].map((value) => (
                  <option key={value} value={value}>{titleCase(value)}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="table-wrap">
            {analyses.isLoading ? (
              <LoadingBlock rows={7} />
            ) : analyses.isError ? (
              <ErrorState message={errorMessage(analyses.error)} onRetry={() => void analyses.refetch()} />
            ) : (analyses.data?.items.length ?? 0) === 0 ? (
              <EmptyState title="No analyses yet" description="Open a finding or hunting result and request a Dolphin analysis." />
            ) : (
              <table className="data">
                <thead><tr><th>Scope</th><th>Task</th><th>Status</th><th>Model</th><th>Injection signals</th><th>Duration</th><th>Created</th></tr></thead>
                <tbody>
                  {analyses.data?.items.map((analysis) => (
                    <tr key={analysis._id} className="clickable" onClick={() => setSelected(analysis._id)}>
                      <td>
                        <div className="cell-strong">{titleCase(analysis.scope)}</div>
                        <div className="xsmall dim mono">{analysis.refId}</div>
                      </td>
                      <td className="cell-muted small">{titleCase(analysis.task)}</td>
                      <td><Badge value={analysis.status} /></td>
                      <td className="cell-muted small">{analysis.model ?? '—'}</td>
                      <td>
                        {(analysis.safety?.injectionSignals?.length ?? 0) > 0 ? (
                          <span className="badge badge-warning">{analysis.safety?.injectionSignals?.length} signal(s)</span>
                        ) : (
                          <span className="xsmall dim">none</span>
                        )}
                      </td>
                      <td className="cell-muted small">{analysis.durationMs ? `${analysis.durationMs} ms` : '—'}</td>
                      <td className="cell-muted small" title={formatDate(analysis.createdAt)}>{timeAgo(analysis.createdAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {analyses.data ? <Pagination page={page} pageSize={25} total={analyses.data.total} onPage={setPage} /> : null}
        </Card>
      ) : null}

      {tab === 'safety' ? (
        <div className="grid grid-2">
          <Card>
            <CardHead title="Prompt-injection defenses" />
            <div className="card-body">
              <ul className="small muted" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.9 }}>
                <li>Stored evidence is escaped, length-capped and wrapped in explicit untrusted-evidence delimiters.</li>
                <li>Known override/jailbreak patterns are detected and recorded as safety metadata, not silently ignored.</li>
                <li>The model response must parse against a strict Zod schema before any field is displayed as structured output.</li>
                <li>Invalid JSON is preserved verbatim for review and marked invalid; it is never partially executed.</li>
                <li>The model is never granted arbitrary tools, shell access, HTTP access or remediation authority. Babushka calls the configured local Ollama API.</li>
              </ul>
            </div>
          </Card>
          <Card>
            <CardHead title="Operational notes" />
            <div className="card-body">
              <ul className="small muted" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.9 }}>
                <li>Default target is the Ollama service on the host; no model weights are downloaded by Babushka itself.</li>
                <li>Model choice is explicit configuration. Switching to Dolphin 3 requires the model to be present on the Ollama host.</li>
                <li>AI output is advisory. It cannot approve, execute or verify remediation.</li>
                <li>All analyses retain model name, prompt version, duration and safety flags for audit.</li>
              </ul>
            </div>
          </Card>
        </div>
      ) : null}

      {selected ? <AnalysisModal id={selected} onClose={() => setSelected(null)} /> : null}
    </div>
  );
}

function AnalysisModal({ id, onClose }: { id: string; onClose: () => void }) {
  const query = useQuery({
    queryKey: ['ai-analysis', id],
    queryFn: () => api.get<AiAnalysisRow>(`/ai/analyses/${id}`),
  });

  const analysis = query.data;

  return (
    <Modal wide title="Dolphin analysis" subtitle={analysis ? `${analysis.scope} · ${analysis.refId}` : id} onClose={onClose}>
      {query.isLoading ? (
        <LoadingBlock rows={8} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : analysis ? (
        <div className="stack">
          <div className="row">
            <Badge value={analysis.status} />
            <span className="small dim">{analysis.model}</span>
            <span className="small dim">· prompt {analysis.promptVersion}</span>
            <span className="small dim">· {formatDate(analysis.createdAt)}</span>
          </div>

          {analysis.safety?.injectionSignals && analysis.safety.injectionSignals.length > 0 ? (
            <div className="alert alert-warning">
              <ShieldCheck size={16} />
              <span>Injection signals detected: {analysis.safety.injectionSignals.join(', ')}. The content was still treated as data only.</span>
            </div>
          ) : null}

          {analysis.output ? (
            <>
              <div>
                <div className="field-label">Summary</div>
                <p className="small">{String((analysis.output as Record<string, unknown>).summary ?? '')}</p>
              </div>
              <JsonView value={analysis.output} maxHeight={420} />
            </>
          ) : (
            <div className="stack-sm">
              <div className="alert alert-danger">{analysis.error ?? 'No valid structured output was produced.'}</div>
              {analysis.rawOutput ? <JsonView value={analysis.rawOutput} maxHeight={420} /> : null}
            </div>
          )}

          <div className="xsmall dim">
            This analysis is advisory. Human review remains mandatory for every decision, containment action and remediation.
          </div>
        </div>
      ) : null}
    </Modal>
  );
}
