import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { AlertTriangle, ArrowRight, KeyRound, Sparkles, Workflow } from 'lucide-react';
import { useAuth } from '../state/AuthContext';
import { errorMessage } from '../lib/api';

export function LoginPage() {
  const { user, login, loading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!loading && user) {
    const from = (location.state as { from?: string } | null)?.from ?? '/';
    return <Navigate to={from} replace />;
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(email.trim(), password);
      navigate('/', { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-art">
        <div>
          <div className="brand" style={{ padding: 0 }}>
            <div className="brand-mark">
              <img src="/logo.png" alt="Babushka emblem" />
            </div>
            <div>
              <div className="brand-name">BABUSHKA</div>
              <div className="brand-sub">Security Operations</div>
            </div>
          </div>

          <div className="login-emblem" aria-hidden="true">
            <div className="login-emblem-ring">
              <img src="/logo.png" alt="" />
            </div>
            <div className="login-emblem-caption">
              <span>“She sees what others overlook”</span>
              <small>Engraved seal · Babushka SOC</small>
            </div>
          </div>

          <div style={{ marginTop: 40 }}>
            <h1 className="login-headline">
              Detect reactively.
              <br />
              <em>Prevent proactively.</em>
            </h1>
            <p className="login-copy">
              One platform for alert triage and containment, continuous posture assessment, threat hunting and guarded,
              human-approved remediation — sharing threat intelligence across both workflows.
            </p>

            <div className="login-points">
              <div className="login-point">
                <Workflow />
                <span>
                  <strong>Reactive workflow:</strong> Wazuh, Suricata and Fail2ban signals enrich against shared intel, open incidents and never contain without approval.
                </span>
              </div>
              <div className="login-point">
                <Sparkles />
                <span>
                  <strong>Proactive workflow:</strong> scheduled assessments, hunting campaigns and a local Dolphin model that explains findings without executing anything.
                </span>
              </div>
              <div className="login-point">
                <KeyRound />
                <span>
                  <strong>Guarded remediation:</strong> scripts are independently validated, frozen at approval and verified after execution — exit codes never claim resolution.
                </span>
              </div>
            </div>
          </div>
        </div>

        <p className="small dim">BABUSHKA v1.0 · TP6 lab deployment · All activity is logged in a tamper-evident audit chain.</p>
      </div>

      <div className="login-form-side">
        <div className="login-card card">
          <div className="card-body" style={{ padding: 28 }}>
            <h1>Sign in</h1>
            <p className="sub">Use your Babushka operator account.</p>

            {error ? (
              <div className="alert alert-danger" style={{ marginBottom: 16 }}>
                <AlertTriangle size={16} />
                <span>{error}</span>
              </div>
            ) : null}

            <form onSubmit={submit}>
              <div className="field">
                <label className="field-label" htmlFor="email">
                  Email
                </label>
                <input
                  id="email"
                  className="input"
                  type="email"
                  autoComplete="username"
                  placeholder="analyst@babushka.local"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                  required
                  autoFocus
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="password">
                  Password
                </label>
                <input
                  id="password"
                  className="input"
                  type="password"
                  autoComplete="current-password"
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  required
                />
                <div className="field-help">Sessions are server-side, httpOnly and expire automatically.</div>
              </div>

              <button className="btn btn-primary" type="submit" disabled={busy} style={{ width: '100%', height: 38 }}>
                {busy ? <span className="spinner" /> : <ArrowRight size={15} />}
                {busy ? 'Signing in…' : 'Sign in'}
              </button>
            </form>

            <p className="xsmall dim" style={{ marginTop: 18, lineHeight: 1.6 }}>
              Accounts are provisioned by an administrator or the <code>create-admin</code> script. There is no self-registration.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
