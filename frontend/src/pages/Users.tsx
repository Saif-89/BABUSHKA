import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Lock, Plus, UserCog } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import { formatDate, titleCase } from '../lib/format';
import { Badge, Card, CardHead, EmptyState, ErrorState, LoadingBlock, Modal } from '../components/ui';
import { useAuth } from '../state/AuthContext';
import { useToast } from '../state/ToastContext';

interface UserRow {
  id: string;
  email: string;
  name: string;
  role: string;
  active: boolean;
  mustChangePassword: boolean;
  lastLoginAt?: string;
  lockedUntil?: string;
  createdAt?: string;
}

const roles = ['admin', 'analyst', 'operator', 'viewer'];

export function UsersPage() {
  const { user } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [createOpen, setCreateOpen] = useState(false);
  const [resetFor, setResetFor] = useState<UserRow | null>(null);

  const query = useQuery({
    queryKey: ['users'],
    queryFn: () => api.get<{ items: UserRow[] }>('/users'),
  });

  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) => api.patch(`/users/${id}`, body),
    onSuccess: () => {
      toast.success('User updated.');
      void queryClient.invalidateQueries({ queryKey: ['users'] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="page-title">Users & access</h1>
          <p className="page-desc">
            Role-based access control. Remediation approval and execution are separate permissions; execute is granted only to
            operators and administrators.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn btn-primary" onClick={() => setCreateOpen(true)}>
            <Plus size={15} /> New user
          </button>
        </div>
      </div>

      <Card>
        <div className="table-wrap">
          {query.isLoading ? (
            <LoadingBlock rows={6} />
          ) : query.isError ? (
            <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          ) : (query.data?.items.length ?? 0) === 0 ? (
            <EmptyState title="No users" description="Create the first administrator with the create-admin script or this page." />
          ) : (
            <table className="data">
              <thead><tr><th>User</th><th>Role</th><th>Active</th><th>Password</th><th>Last login</th><th>Locked</th><th /></tr></thead>
              <tbody>
                {query.data?.items.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <div className="cell-strong">{row.name}</div>
                      <div className="xsmall dim">{row.email}</div>
                    </td>
                    <td>
                      <select
                        className="select"
                        style={{ width: 120 }}
                        value={row.role}
                        onChange={(event) => update.mutate({ id: row.id, body: { role: event.target.value } })}
                        disabled={row.id === user?.id}
                      >
                        {roles.map((role) => <option key={role} value={role}>{titleCase(role)}</option>)}
                      </select>
                    </td>
                    <td>
                      <label className="row" style={{ gap: 6 }}>
                        <input
                          type="checkbox"
                          checked={row.active}
                          disabled={row.id === user?.id}
                          onChange={(event) => update.mutate({ id: row.id, body: { active: event.target.checked } })}
                        />
                        <span className="xsmall dim">{row.active ? 'active' : 'disabled'}</span>
                      </label>
                    </td>
                    <td>{row.mustChangePassword ? <Badge value="pending" /> : <Badge value="verified" />}</td>
                    <td className="cell-muted small">{row.lastLoginAt ? formatDate(row.lastLoginAt) : 'never'}</td>
                    <td className="cell-muted small">{row.lockedUntil ? formatDate(row.lockedUntil) : '—'}</td>
                    <td>
                      <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                        {row.lockedUntil ? (
                          <button className="btn btn-sm btn-ghost" onClick={() => update.mutate({ id: row.id, body: { unlock: true } })}>
                            <Lock size={13} /> Unlock
                          </button>
                        ) : null}
                        <button className="btn btn-sm btn-ghost" onClick={() => setResetFor(row)}>
                          <KeyRound size={13} /> Reset
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </Card>

      <Card>
        <CardHead title="Role model" subtitle="Effective permission summary" />
        <div className="card-body">
          <div className="grid grid-4">
            {[
              { role: 'Viewer', text: 'Read-only across alerts, findings, assets, intel, AI and remediation proposals.' },
              { role: 'Analyst', text: 'Triage, hunt, assess, sync intel, analyze and propose/approve remediation. Cannot execute.' },
              { role: 'Operator', text: 'Asset metadata, assessment runs, integration tests and guarded remediation execution.' },
              { role: 'Admin', text: 'Everything, plus integrations, users, settings and audit access.' },
            ].map((entry) => (
              <div key={entry.role} style={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 9, padding: '12px 13px' }}>
                <div className="row" style={{ gap: 6, marginBottom: 6 }}><UserCog size={14} /><span className="cell-strong small">{entry.role}</span></div>
                <div className="xsmall muted">{entry.text}</div>
              </div>
            ))}
          </div>
        </div>
      </Card>

      {createOpen ? <CreateUserModal onClose={() => setCreateOpen(false)} /> : null}
      {resetFor ? <ResetPasswordModal user={resetFor} onClose={() => setResetFor(null)} /> : null}
    </div>
  );
}

function CreateUserModal({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState('analyst');
  const [password, setPassword] = useState('');

  const mutation = useMutation({
    mutationFn: () => api.post('/users', { email, name, role, password }),
    onSuccess: () => {
      toast.success('User created with a forced password change at first login.');
      void queryClient.invalidateQueries({ queryKey: ['users'] });
      onClose();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <Modal
      title="Create a user"
      subtitle="The user must change this password at first login."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={() => mutation.mutate()} disabled={mutation.isPending || !email || !name || password.length < 12}>
            {mutation.isPending ? <span className="spinner" /> : <Plus size={15} />} Create user
          </button>
        </>
      }
    >
      <div className="form-row">
        <div className="field">
          <label className="field-label">Name</label>
          <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
        </div>
        <div className="field">
          <label className="field-label">Role</label>
          <select className="select" value={role} onChange={(event) => setRole(event.target.value)}>
            {roles.map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}
          </select>
        </div>
      </div>
      <div className="field">
        <label className="field-label">Email</label>
        <input className="input" type="email" value={email} onChange={(event) => setEmail(event.target.value)} />
      </div>
      <div className="field">
        <label className="field-label">Initial password</label>
        <input className="input" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} />
        <div className="field-help">At least 12 characters with mixed case, a digit and a symbol.</div>
      </div>
    </Modal>
  );
}

function ResetPasswordModal({ user, onClose }: { user: UserRow; onClose: () => void }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [password, setPassword] = useState('');

  const mutation = useMutation({
    mutationFn: () => api.patch(`/users/${user.id}`, { resetPassword: password }),
    onSuccess: () => {
      toast.success('Password reset. All sessions for this user were revoked.');
      void queryClient.invalidateQueries({ queryKey: ['users'] });
      onClose();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <Modal
      title={`Reset password for ${user.email}`}
      subtitle="All active sessions are revoked immediately."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-danger" onClick={() => mutation.mutate()} disabled={mutation.isPending || password.length < 12}>
            {mutation.isPending ? <span className="spinner" /> : <KeyRound size={15} />} Reset password
          </button>
        </>
      }
    >
      <div className="field">
        <label className="field-label">New password</label>
        <input className="input" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} />
        <div className="field-help">At least 12 characters with mixed case, a digit and a symbol. The user must change it at next login.</div>
      </div>
    </Modal>
  );
}
