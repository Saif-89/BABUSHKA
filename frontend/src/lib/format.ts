export function titleCase(value?: string | null): string {
  if (!value) return '—';
  return value
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

export function formatDate(value?: string | Date | null): string {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatDay(value?: string | Date | null): string {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' });
}

export function timeAgo(value?: string | Date | null): string {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (Math.abs(seconds) < 60) return seconds <= 0 ? 'just now' : `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (Math.abs(minutes) < 60) return minutes < 0 ? `in ${Math.abs(minutes)}m` : `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (Math.abs(hours) < 24) return hours < 0 ? `in ${Math.abs(hours)}h` : `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (Math.abs(days) < 30) return days < 0 ? `in ${Math.abs(days)}d` : `${days}d ago`;
  return formatDay(date);
}

export function duration(value?: number | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) return '—';
  if (value < 1000) return `${Math.round(value)} ms`;
  if (value < 60_000) return `${(value / 1000).toFixed(1)} s`;
  return `${Math.floor(value / 60_000)}m ${Math.round((value % 60_000) / 1000)}s`;
}

export function percent(value?: number | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) return '—';
  return `${Math.round(value)}%`;
}

export function truncate(value?: string | null, length = 120): string {
  if (!value) return '—';
  return value.length > length ? `${value.slice(0, length - 1)}…` : value;
}

export function humanFileSize(bytes?: number): string {
  if (!bytes || bytes < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let index = 0;
  let size = bytes;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

export function safeJson(value: unknown, maxLength = 20000): string {
  try {
    const text = JSON.stringify(value, null, 2) ?? '';
    return text.length > maxLength ? `${text.slice(0, maxLength)}\n… (truncated)` : text;
  } catch {
    return String(value);
  }
}

export const severityOrder = ['critical', 'high', 'medium', 'low', 'informational'] as const;

export function severityRank(value?: string): number {
  const index = severityOrder.indexOf((value ?? '') as (typeof severityOrder)[number]);
  return index === -1 ? 99 : index;
}

export function asList(value?: string | string[] | null): string[] {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}
