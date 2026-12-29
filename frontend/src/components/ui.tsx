import { useEffect, useState, type CSSProperties, type ReactNode } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight, Copy, Inbox, RefreshCw, X } from 'lucide-react';
import { formatDate, titleCase } from '../lib/format';

const severityClass: Record<string, string> = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
  informational: 'badge-info',
};

const statusClass: Record<string, string> = {
  open: 'badge-danger',
  investigating: 'badge-warning',
  contained: 'badge-accent',
  resolved: 'badge-success',
  closed: 'badge-neutral',
  received: 'badge-neutral',
  queued: 'badge-neutral',
  processing: 'badge-warning',
  processed: 'badge-success',
  processed_with_errors: 'badge-warning',
  failed: 'badge-danger',
  duplicate: 'badge-info',
  pending_approval: 'badge-warning',
  approved: 'badge-accent',
  executing: 'badge-warning',
  executed: 'badge-success',
  rejected: 'badge-danger',
  cancelled: 'badge-neutral',
  verified_resolved: 'badge-success',
  verification_required: 'badge-warning',
  execution_failed: 'badge-danger',
  validation_failed: 'badge-danger',
  accepted_risk: 'badge-info',
  false_positive: 'badge-neutral',
  remediation_pending: 'badge-warning',
  acknowledged: 'badge-accent',
  reopened: 'badge-danger',
  connected: 'badge-success',
  disabled: 'badge-neutral',
  configuration_incomplete: 'badge-warning',
  authentication_failed: 'badge-danger',
  service_unavailable: 'badge-danger',
  error: 'badge-danger',
  unknown: 'badge-neutral',
  completed: 'badge-success',
  partial: 'badge-warning',
  running: 'badge-accent',
  succeeded: 'badge-success',
  verified: 'badge-success',
  inconclusive: 'badge-warning',
  not_started: 'badge-neutral',
  pending: 'badge-warning',
  new: 'badge-accent',
  triaged: 'badge-success',
  dismissed: 'badge-neutral',
  escalated: 'badge-danger',
  confirmed: 'badge-danger',
  // Decision Desk lifecycle
  block_requested: 'badge-warning',
  block_approved: 'badge-accent',
  block_executing: 'badge-warning',
  block_executed: 'badge-accent',
  blocked: 'badge-success',
  block_failed: 'badge-danger',
  report_ready: 'badge-accent',
  idle: 'badge-neutral',
  ok: 'badge-success',
  skipped: 'badge-neutral',
  pass: 'badge-success',
  failure: 'badge-danger',
  success: 'badge-success',
  finished: 'badge-success',
  timeout: 'badge-danger',
  not_configured: 'badge-warning',
  unavailable: 'badge-danger',
  active: 'badge-success',
  inactive: 'badge-neutral',
  covered: 'badge-success',
  'not covered': 'badge-neutral',
  online: 'badge-success',
  offline: 'badge-warning',
};

const labelOverrides: Record<string, string> = {
  pending_approval: 'pending approval',
  processed_with_errors: 'processed with errors',
  configuration_incomplete: 'config incomplete',
  authentication_failed: 'auth failed',
  service_unavailable: 'unavailable',
  verification_required: 'verify',
  verified_resolved: 'verified resolved',
  execution_failed: 'execution failed',
  validation_failed: 'validation failed',
  accepted_risk: 'risk accepted',
  remediation_pending: 'remediation pending',
  false_positive: 'false positive',
  not_started: 'not started',
  configuration: 'config',
  block_requested: 'block requested',
  block_approved: 'block approved',
  block_executing: 'executing block',
  block_executed: 'block executed',
  block_failed: 'block failed',
  report_ready: 'report ready',
  not_configured: 'not configured',
  running: 'running',
};

export function labelFor(value?: string | null): string {
  if (!value) return '—';
  return labelOverrides[value] ?? titleCase(value);
}

export function Badge({ value, className }: { value?: string | null; className?: string }) {
  const key = (value ?? '').toLowerCase();
  const style = severityClass[key] ?? statusClass[key] ?? 'badge-neutral';
  return <span className={`badge ${style} ${className ?? ''}`}>{labelFor(value)}</span>;
}

export function SeverityBadge({ value }: { value?: string | null }) {
  return <Badge value={value ?? 'informational'} />;
}

export function Card({ children, className, style }: { children: ReactNode; className?: string; style?: CSSProperties }) {
  return <section className={`card ${className ?? ''}`} style={style}>{children}</section>;
}

export function CardHead({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="card-header">
      <div className="grow">
        <div className="card-title">{title}</div>
        {subtitle ? <div className="card-sub">{subtitle}</div> : null}
      </div>
      {actions ? <div className="row">{actions}</div> : null}
    </header>
  );
}

export function Stat({
  label,
  value,
  hint,
  tone,
  icon,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: 'critical' | 'high' | 'medium' | 'low' | 'success';
  icon?: ReactNode;
}) {
  return (
    <div className="card stat">
      <div className="stat-label">{label}</div>
      <div className={`stat-value ${tone ? `tone-${tone}` : ''}`}>{value}</div>
      {hint ? <div className="stat-hint">{hint}</div> : null}
      {icon ? <div className="stat-icon">{icon}</div> : null}
    </div>
  );
}

export function EmptyState({ title, description, action }: { title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-icon">
        <Inbox size={20} />
      </div>
      <div className="empty-title">{title}</div>
      {description ? <div className="empty-desc">{description}</div> : null}
      {action ? <div className="mt-16">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="empty">
      <div className="empty-icon" style={{ color: 'var(--critical)' }}>
        <AlertTriangle size={20} />
      </div>
      <div className="empty-title">Unable to load data</div>
      <div className="empty-desc">{message}</div>
      {onRetry ? (
        <div className="mt-16">
          <button className="btn btn-sm" onClick={onRetry}>
            <RefreshCw size={14} /> Retry
          </button>
        </div>
      ) : null}
    </div>
  );
}

export function LoadingBlock({ rows = 4 }: { rows?: number }) {
  return (
    <div className="card-body">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="skeleton loading-line" style={{ width: `${92 - index * 9}%` }} />
      ))}
    </div>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="pagination">
      <span>
        {total === 0 ? 'No results' : `${(page - 1) * pageSize + 1}–${Math.min(page * pageSize, total)} of ${total}`}
      </span>
      <button className="icon-button" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page">
        <ChevronLeft size={15} />
      </button>
      <span>
        page {page} / {pages}
      </span>
      <button className="icon-button" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page">
        <ChevronRight size={15} />
      </button>
    </div>
  );
}

export function Modal({
  title,
  subtitle,
  children,
  footer,
  onClose,
  wide,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  wide?: boolean;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <div className="modal" style={wide ? { maxWidth: 980 } : undefined}>
        <div className="modal-header">
          <div>
            <h3 style={{ fontSize: 15 }}>{title}</h3>
            {subtitle ? <div className="card-sub">{subtitle}</div> : null}
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            <X size={15} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-footer">{footer}</div> : null}
      </div>
    </div>
  );
}

export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: Array<{ id: T; label: string; count?: number }>;
  active: T;
  onChange: (id: T) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.id}
          role="tab"
          aria-selected={active === tab.id}
          className={`tab ${active === tab.id ? 'active' : ''}`}
          onClick={() => onChange(tab.id)}
        >
          {tab.label}
          {tab.count !== undefined ? <span className="dim small"> · {tab.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function DefinitionList({ rows }: { rows: Array<{ label: string; value: ReactNode }> }) {
  return (
    <dl className="kv">
      {rows.map((row) => (
        <div key={row.label} style={{ display: 'contents' }}>
          <dt>{row.label}</dt>
          <dd>{row.value ?? '—'}</dd>
        </div>
      ))}
    </dl>
  );
}

export function JsonView({ value, maxHeight }: { value: unknown; maxHeight?: number }) {
  const text = (() => {
    try {
      return JSON.stringify(value, null, 2) ?? '';
    } catch {
      return String(value);
    }
  })();
  return (
    <pre className="code-block" style={maxHeight ? { maxHeight } : undefined}>
      {text.length > 40_000 ? `${text.slice(0, 40_000)}\n… truncated` : text}
    </pre>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className="btn btn-sm btn-ghost"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        } catch {
          setCopied(false);
        }
      }}
      title={label}
    >
      <Copy size={13} /> {copied ? 'Copied' : label}
    </button>
  );
}

export function TimeCell({ value }: { value?: string | null }) {
  if (!value) return <span className="dim">—</span>;
  return (
    <span className="cell-muted" title={formatDate(value)}>
      {formatDate(value)}
    </span>
  );
}

export function Sparkline({ values, tone = 'var(--accent)' }: { values: number[]; tone?: string }) {
  const max = Math.max(1, ...values);
  return (
    <div className="row" style={{ gap: 3, alignItems: 'flex-end', height: 34 }}>
      {values.map((value, index) => (
        <div
          key={index}
          style={{
            width: 6,
            height: `${Math.max(6, (value / max) * 100)}%`,
            background: tone,
            opacity: 0.35 + (index / Math.max(1, values.length - 1)) * 0.65,
            borderRadius: 2,
          }}
        />
      ))}
    </div>
  );
}
