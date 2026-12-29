import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Plug, RefreshCw, Save, Settings2, ShieldCheck, XCircle } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import type { Integration } from '../lib/types';
import { formatDate, timeAgo, titleCase } from '../lib/format';
import {
  Badge,
  Card,
  CardHead,
  LoadingBlock,
  EmptyState,
  ErrorState,
  Modal,
} from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

export function IntegrationsPage() {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState<string | null>(null);

  const list = useQuery({
    queryKey: ['integrations'],
    queryFn: () => api.get<{ items: Integration[]; categories: string[] }>('/integrations'),
    refetchInterval: 60_000,
  });

  const testAll = useMutation({
    mutationFn: () => api.post<{ results: Array<{ key: string; state: string; message: string }>; connected: number; total: number }>('/integrations/test-all'),
    onSuccess: (result) => {
      toast.success(`Tested ${result.total} integrations: ${result.connected} connected.`);
      const failing = result.results.filter((entry) => entry.state !== 'connected' && entry.state !== 'disabled');
      if (failing.length > 0) {
        toast.error(`${failing.length} integration(s) not connected: ${failing.map((entry) => entry.key).join(', ')}`);
      }
      void queryClient.invalidateQueries({ queryKey: ['integrations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  const testOne = useMutation({
    mutationFn: (key: string) => api.post<{ key: string; state: string; message: string; latencyMs: number }>(`/integrations/${key}/test`),
    onSuccess: (result) => {
      if (result.state === 'connected') toast.success(`${result.key}: connected (${result.latencyMs} ms).`);
      else toast.error(`${result.key}: ${result.state} — ${result.message}`);
      void queryClient.invalidateQueries({ queryKey: ['integrations'] });
      void queryClient.invalidateQueries({ queryKey: ['integration', result.key] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (list.isLoading) return <LoadingBlock rows={10} />;
  if (list.isError) return <ErrorState message={errorMessage(list.error)} onRetry={() => void list.refetch()} />;

  const items = list.data?.items ?? [];
  const categories = list.data?.categories ?? [];
  const connected = items.filter((item) => item.status.state === 'connected').length;
  const configured = items.filter((item) => item.configured).length;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Integrations</h1>
          <p className="page-desc">
            Connection settings for the external services Babushka orchestrates. Secrets are encrypted at rest, never returned to
            the browser, and only presence is exposed. A green badge always reflects a real connection test.
          </p>
        </div>
        <div className="page-actions">
          <span className="conn-pill"><span className="dot ok" /> {connected} connected</span>
          <span className="conn-pill">{configured} configured / {items.length}</span>
          {can('integrations:test') ? (
            <button className="btn" onClick={() => testAll.mutate()} disabled={testAll.isPending}>
              {testAll.isPending ? <span className="spinner" /> : <RefreshCw size={15} />} Test all
            </button>
          ) : null}
        </div>
      </div>

      {items.length === 0 ? (
        <Card><EmptyState title="No integrations registered" description="This should not happen; check the API startup logs and integration bootstrap." /></Card>
      ) : (
        categories.map((category) => {
          const entries = items.filter((item) => item.category === category);
          return (
            <div key={category} className="stack">
              <div className="section-title" style={{ marginBottom: 0 }}>{category}</div>
              <div className="grid grid-3">
                {entries.map((integration) => (
                  <Card key={integration.key}>
                    <div className="card-body">
                      <div className="row-between" style={{ alignItems: 'flex-start' }}>
                        <div>
                          <div className="cell-strong">{integration.name}</div>
                          <div className="xsmall dim mono">{integration.key}</div>
                        </div>
                        <Badge value={integration.enabled ? integration.status.state : 'disabled'} />
                      </div>
                      <p className="xsmall muted mt-8" style={{ minHeight: 34 }}>{integration.description}</p>
                      <div className="row-between mt-8">
                        <span className="xsmall dim">
                          {integration.configured ? `source: ${integration.source}` : `missing: ${integration.missing.join(', ')}`}
                        </span>
                        <span className="xsmall dim">{integration.status.lastSuccessAt ? timeAgo(integration.status.lastSuccessAt) : 'never tested'}</span>
                      </div>
                      <div className="row mt-16">
                        <button className="btn btn-sm" onClick={() => setSelected(integration.key)}>
                          <Settings2 size={14} /> Configure
                        </button>
                        {can('integrations:test') ? (
                          <button className="btn btn-sm btn-ghost" onClick={() => testOne.mutate(integration.key)} disabled={testOne.isPending}>
                            {testOne.isPending && testOne.variables === integration.key ? <span className="spinner" /> : <ShieldCheck size={14} />} Test
                          </button>
                        ) : null}
                      </div>
                    </div>
                  </Card>
                ))}
              </div>
            </div>
          );
        })
      )}

      {selected ? <IntegrationModal integrationKey={selected} onClose={() => setSelected(null)} /> : null}
    </div>
  );
}

function IntegrationModal({ integrationKey, onClose }: { integrationKey: string; onClose: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: ['integration', integrationKey],
    queryFn: () => api.get<Integration>(`/integrations/${integrationKey}`),
  });

  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [settings, setSettings] = useState<Record<string, unknown> | null>(null);
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [clear, setClear] = useState<Record<string, boolean>>({});

  const integration = query.data;
  const effectiveEnabled = enabled ?? integration?.enabled ?? false;
  const effectiveSettings = settings ?? integration?.settings ?? {};

  const save = useMutation({
    mutationFn: () => {
      const secretPayload: Record<string, string> = {};
      for (const [key, value] of Object.entries(secrets)) if (value) secretPayload[key] = value;
      for (const [key, value] of Object.entries(clear)) if (value) secretPayload[key] = '__CLEAR__';
      return api.put(`/integrations/${integrationKey}`, {
        enabled: effectiveEnabled,
        settings: effectiveSettings,
        secrets: secretPayload,
      });
    },
    onSuccess: () => {
      toast.success('Integration saved. Run a connection test to confirm it works.');
      void queryClient.invalidateQueries({ queryKey: ['integrations'] });
      void queryClient.invalidateQueries({ queryKey: ['integration', integrationKey] });
      setSecrets({});
      setClear({});
      onClose();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <Modal
      wide
      title={integration?.name ?? integrationKey}
      subtitle={integration?.description}
      onClose={onClose}
      footer={
        can('integrations:write') ? (
          <>
            <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
            <button className="btn btn-primary" onClick={() => save.mutate()} disabled={save.isPending || !integration}>
              {save.isPending ? <span className="spinner" /> : <Save size={15} />} Save configuration
            </button>
          </>
        ) : (
          <span className="xsmall dim">Read-only: your role cannot change integrations.</span>
        )
      }
    >
      {query.isLoading ? (
        <LoadingBlock rows={6} />
      ) : query.isError ? (
        <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : integration ? (
        <div className="stack">
          <div className="row-between" style={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 9, padding: '10px 12px' }}>
            <div className="row">
              <Badge value={integration.enabled ? integration.status.state : 'disabled'} />
              <span className="xsmall dim">source: {integration.source}</span>
            </div>
            <label className="row small muted" style={{ gap: 8 }}>
              <input
                type="checkbox"
                checked={effectiveEnabled}
                disabled={!can('integrations:write')}
                onChange={(event) => setEnabled(event.target.checked)}
              />
              Enabled
            </label>
          </div>

          {integration.status.message ? (
            <div className="alert alert-info">
              <Plug size={16} />
              <span>
                {integration.status.message}
                {integration.status.lastCheckedAt ? ` · checked ${formatDate(integration.status.lastCheckedAt)}` : ''}
              </span>
            </div>
          ) : null}

          {integration.missing.length > 0 ? (
            <div className="alert alert-warning">
              <XCircle size={16} />
              <span>Missing required configuration: {integration.missing.join(', ')}</span>
            </div>
          ) : null}

          <div className="form-row">
            {integration.fields.map((field) => {
              if (field.secret) {
                return (
                  <div className="field" key={field.key}>
                    <label className="field-label">{field.label}</label>
                    <input
                      className="input"
                      type="password"
                      autoComplete="new-password"
                      disabled={!can('integrations:write')}
                      placeholder={integration.secretSet[field.key] ? '•••••••• configured — blank keeps it' : field.placeholder ?? 'Not set'}
                      value={secrets[field.key] ?? ''}
                      onChange={(event) => setSecrets((current) => ({ ...current, [field.key]: event.target.value }))}
                    />
                    <div className="row-between">
                      <span className="field-help">{field.help ?? (integration.secretSet[field.key] ? 'A secret is stored.' : 'No secret stored.')}</span>
                      {integration.secretSet[field.key] ? (
                        <label className="xsmall dim row" style={{ gap: 5 }}>
                          <input
                            type="checkbox"
                            checked={Boolean(clear[field.key])}
                            disabled={!can('integrations:write')}
                            onChange={(event) => setClear((current) => ({ ...current, [field.key]: event.target.checked }))}
                          />
                          clear
                        </label>
                      ) : null}
                    </div>
                  </div>
                );
              }

              if (field.type === 'boolean') {
                return (
                  <div className="field" key={field.key}>
                    <label className="field-label">{field.label}</label>
                    <label className="row small muted" style={{ gap: 8, height: 34 }}>
                      <input
                        type="checkbox"
                        checked={Boolean(effectiveSettings[field.key])}
                        disabled={!can('integrations:write')}
                        onChange={(event) => setSettings({ ...effectiveSettings, [field.key]: event.target.checked })}
                      />
                      {field.help ?? 'Enabled'}
                    </label>
                  </div>
                );
              }

              if (field.type === 'select') {
                return (
                  <div className="field" key={field.key}>
                    <label className="field-label">{field.label}</label>
                    <select
                      className="select"
                      value={String(effectiveSettings[field.key] ?? '')}
                      disabled={!can('integrations:write')}
                      onChange={(event) => setSettings({ ...effectiveSettings, [field.key]: event.target.value })}
                    >
                      <option value="">Not selected</option>
                      {(field.options ?? []).map((option) => (
                        <option key={option.value} value={option.value}>{option.label}</option>
                      ))}
                    </select>
                    {field.help ? <div className="field-help">{field.help}</div> : null}
                  </div>
                );
              }

              return (
                <div className="field" key={field.key}>
                  <label className="field-label">
                    {field.label} {field.required ? <span style={{ color: 'var(--critical)' }}>*</span> : null}
                  </label>
                  <input
                    className="input"
                    type={field.type === 'number' ? 'number' : 'text'}
                    placeholder={field.placeholder}
                    value={String(effectiveSettings[field.key] ?? '')}
                    disabled={!can('integrations:write')}
                    onChange={(event) =>
                      setSettings({
                        ...effectiveSettings,
                        [field.key]: field.type === 'number' ? Number(event.target.value) : event.target.value,
                      })
                    }
                  />
                  {field.help ? <div className="field-help">{field.help}</div> : null}
                </div>
              );
            })}
          </div>

          {integration.capabilities.length > 0 ? (
            <div>
              <div className="field-label">Capabilities</div>
              <div className="row" style={{ gap: 6 }}>
                {integration.capabilities.map((capability) => (
                  <span key={capability} className="badge badge-neutral">{capability}</span>
                ))}
              </div>
            </div>
          ) : null}

          {integration.status.lastError ? (
            <div className="alert alert-danger">
              <CheckCircle2 size={16} />
              <span>Last error: {integration.status.lastError}</span>
            </div>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}
