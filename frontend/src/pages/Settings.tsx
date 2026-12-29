import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Play, Settings2, ShieldCheck, Terminal } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import { formatDate, titleCase } from '../lib/format';
import { Badge, Card, CardHead, DefinitionList, EmptyState, ErrorState, JsonView, LoadingBlock, Tabs } from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface SettingsResponse {
  effective: Record<string, unknown>;
  scheduler: Record<string, unknown>;
  worker: Record<string, unknown>;
  editable: string[];
  stored: Array<{ key: string; value: unknown; updatedAt?: string }>;
  security: {
    sessionTtlHours: number;
    cookieSecure: boolean;
    ingestSignatureRequired: boolean;
    remediationEnabled: boolean;
    allowUnvalidatedScripts: boolean;
    requireHostKeyVerification: boolean;
    serviceTokenConfigured: boolean;
  };
}

const jobs = ['assessment', 'hunting', 'intel-sync', 'integration-health', 'retention'];

export function SettingsPage() {
  const { user, can, refresh } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'security' | 'editable' | 'operations' | 'password'>('security');

  const query = useQuery({
    queryKey: ['settings'],
    queryFn: () => api.get<SettingsResponse>('/settings'),
    refetchInterval: 30_000,
  });

  const runJob = useMutation({
    mutationFn: (job: string) => api.post<{ job: string; summary: unknown }>(`/operations/jobs/${job}/run`),
    onSuccess: (result) => {
      toast.success(`Job “${result.job}” finished.`);
      void queryClient.invalidateQueries({ queryKey: ['settings'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (query.isLoading) return <LoadingBlock rows={8} />;
  if (query.isError) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-desc">
            Platform policy, editable defaults and operational controls. Environment-provided secrets are never displayed.
          </p>
        </div>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'security', label: 'Security & configuration' },
          { id: 'editable', label: 'Editable defaults' },
          { id: 'operations', label: 'Operations' },
          { id: 'password', label: 'Password' },
        ]}
      />

      {tab === 'security' ? (
        <div className="grid grid-2">
          <Card>
            <CardHead title="Security posture" subtitle="Effective values from environment and stored configuration" />
            <div className="card-body">
              <DefinitionList
                rows={[
                  { label: 'Session TTL', value: `${data.security.sessionTtlHours} h` },
                  { label: 'Secure cookies', value: <Badge value={data.security.cookieSecure ? 'connected' : 'disabled'} /> },
                  { label: 'Ingest signature', value: <Badge value={data.security.ingestSignatureRequired ? 'verified' : 'disabled'} /> },
                  { label: 'Remediation execution', value: <Badge value={data.security.remediationEnabled ? 'connected' : 'disabled'} /> },
                  { label: 'Unvalidated scripts', value: <Badge value={data.security.allowUnvalidatedScripts ? 'failed' : 'verified'} /> },
                  { label: 'Host-key verification', value: <Badge value={data.security.requireHostKeyVerification ? 'verified' : 'failed'} /> },
                  { label: 'Service token', value: <Badge value={data.security.serviceTokenConfigured ? 'configured' : 'configuration_incomplete'} /> },
                ]}
              />
              {!data.security.remediationEnabled ? (
                <div className="alert alert-info mt-16">
                  <ShieldCheck size={16} />
                  <span>Remediation execution is disabled. Proposals, approvals and validation remain fully functional, so the workflow can be rehearsed safely.</span>
                </div>
              ) : null}
              {!data.security.requireHostKeyVerification ? (
                <div className="alert alert-danger mt-16">
                  <ShieldCheck size={16} />
                  <span>SSH host-key verification is disabled. Do not use this configuration outside a disposable lab.</span>
                </div>
              ) : null}
            </div>
          </Card>

          <Card>
            <CardHead title="Scheduler & worker" subtitle="Background loops owned by this API instance" />
            <div className="card-body">
              <div className="field-label">Scheduler</div>
              <JsonView value={data.scheduler} maxHeight={200} />
              <div className="field-label mt-16">Worker</div>
              <JsonView value={data.worker} maxHeight={160} />
            </div>
          </Card>

          <Card className="grid" style={{ gridColumn: '1 / -1' }}>
            <CardHead title="Effective configuration" subtitle="Secrets are redacted before this document is produced" />
            <div className="card-body">
              <JsonView value={data.effective} maxHeight={420} />
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'editable' ? (
        <EditableSettings
          editable={data.editable}
          stored={data.stored}
          canWrite={can('settings:write')}
          onSaved={() => void queryClient.invalidateQueries({ queryKey: ['settings'] })}
        />
      ) : null}

      {tab === 'operations' ? (
        <div className="grid grid-2">
          <Card>
            <CardHead title="Run a job now" subtitle="Jobs are idempotent; concurrency is guarded by the scheduler" />
            <div className="card-body stack-sm">
              {jobs.map((job) => (
                <div key={job} className="row-between">
                  <div>
                    <div className="small cell-strong">{titleCase(job)}</div>
                    <div className="xsmall dim">{job}</div>
                  </div>
                  <button className="btn btn-sm" onClick={() => runJob.mutate(job)} disabled={!can('settings:write') || runJob.isPending}>
                    {runJob.isPending && runJob.variables === job ? <span className="spinner" /> : <Play size={13} />} Run
                  </button>
                </div>
              ))}
              {!can('settings:write') ? <div className="xsmall dim">Only administrators can run jobs.</div> : null}
            </div>
          </Card>
          <Card>
            <CardHead title="Last job result" />
            <div className="card-body">
              {runJob.data ? <JsonView value={runJob.data} maxHeight={360} /> : <EmptyState title="No job run from this session" />}
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'password' ? (
        <div className="grid grid-2">
          <Card>
            <CardHead title="Change your password" subtitle={`Signed in as ${user?.email}`} />
            <div className="card-body">
              <ChangePasswordForm onChanged={() => void refresh()} />
            </div>
          </Card>
          <Card>
            <CardHead title="Session policy" />
            <div className="card-body">
              <ul className="small muted" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.9 }}>
                <li>Passwords are hashed with scrypt; plaintext is never stored or logged.</li>
                <li>Changing a password revokes all other sessions immediately.</li>
                <li>Sessions are httpOnly cookies protected against CSRF by a double-submit token.</li>
                <li>Repeated failed logins lock the account temporarily and are audited.</li>
              </ul>
            </div>
          </Card>
        </div>
      ) : null}
    </div>
  );
}

function EditableSettings({
  editable,
  stored,
  canWrite,
  onSaved,
}: {
  editable: string[];
  stored: SettingsResponse['stored'];
  canWrite: boolean;
  onSaved: () => void;
}) {
  const toast = useToast();
  const [key, setKey] = useState(editable[0] ?? '');
  const [value, setValue] = useState('');

  const save = useMutation({
    mutationFn: () => {
      let parsed: unknown = value;
      try {
        parsed = JSON.parse(value);
      } catch {
        parsed = value;
      }
      return api.put('/settings', { key, value: parsed });
    },
    onSuccess: () => {
      toast.success('Setting saved.');
      onSaved();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="grid grid-2">
      <Card>
        <CardHead title="Stored overrides" subtitle="Values below override environment defaults for this installation" />
        <div className="card-body">
          {stored.length === 0 ? (
            <EmptyState title="No overrides stored" description="The effective configuration is entirely environment-derived." />
          ) : (
            <div className="stack-sm">
              {stored.map((entry) => (
                <div key={entry.key} className="row-between" style={{ borderBottom: '1px solid var(--border)', paddingBottom: 8 }}>
                  <div>
                    <div className="small cell-strong mono">{entry.key}</div>
                    <div className="xsmall dim">updated {formatDate(entry.updatedAt)}</div>
                  </div>
                  <JsonView value={entry.value} maxHeight={100} />
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      <Card>
        <CardHead title="Set a value" subtitle="Input accepts JSON (true, 24, [..]) or plain text" />
        <div className="card-body">
          <div className="field">
            <label className="field-label">Setting</label>
            <select className="select" value={key} onChange={(event) => setKey(event.target.value)} disabled={!canWrite}>
              {editable.map((entry) => <option key={entry} value={entry}>{entry}</option>)}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Value</label>
            <textarea className="textarea" value={value} onChange={(event) => setValue(event.target.value)} disabled={!canWrite} placeholder="true" />
          </div>
          <button className="btn btn-primary" onClick={() => save.mutate()} disabled={!canWrite || save.isPending || !key}>
            {save.isPending ? <span className="spinner" /> : <Settings2 size={15} />} Save setting
          </button>
          {!canWrite ? <div className="field-help">Only administrators can change settings.</div> : null}
        </div>
      </Card>
    </div>
  );
}

function ChangePasswordForm({ onChanged }: { onChanged: () => void }) {
  const toast = useToast();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: () => api.post('/auth/change-password', { currentPassword, newPassword }),
    onSuccess: () => {
      toast.success('Password changed. Sign in again with the new password.');
      onChanged();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div>
      {localError ? <div className="alert alert-danger" style={{ marginBottom: 12 }}>{localError}</div> : null}
      <div className="field">
        <label className="field-label">Current password</label>
        <input className="input" type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} />
      </div>
      <div className="field">
        <label className="field-label">New password</label>
        <input className="input" type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} />
        <div className="field-help">Minimum 12 characters, with upper/lower case, a digit and a symbol. Avoid the account name.</div>
      </div>
      <div className="field">
        <label className="field-label">Confirm new password</label>
        <input className="input" type="password" autoComplete="new-password" value={confirm} onChange={(event) => setConfirm(event.target.value)} />
      </div>
      <button
        className="btn btn-primary"
        disabled={mutation.isPending}
        onClick={() => {
          setLocalError(null);
          if (newPassword !== confirm) {
            setLocalError('The new passwords do not match.');
            return;
          }
          if (newPassword.length < 12) {
            setLocalError('The new password must be at least 12 characters.');
            return;
          }
          mutation.mutate();
        }}
      >
        {mutation.isPending ? <span className="spinner" /> : <KeyRound size={15} />} Change password
      </button>
      <div className="alert alert-info mt-16">
        <Terminal size={16} />
        <span>Lost the administrator password? Use the offline <code>create-admin</code> script against the database, then sign in and rotate again.</span>
      </div>
    </div>
  );
}
