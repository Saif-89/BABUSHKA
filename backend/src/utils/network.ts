import net from 'node:net';

export type ObservableType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'sha256' | 'sha1' | 'md5' | 'email' | 'cve';

export interface Observable {
  type: ObservableType;
  value: string;
  /** Dot-path of the source field, e.g. data.srcip. */
  field?: string;
  sourceField?: string;
}

const DOMAIN_RE = /^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;
const HASH_RE = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;

export function isValidIp(value: string): boolean {
  return net.isIP(value) !== 0;
}

export function ipVersion(value: string): 'ipv4' | 'ipv6' | null {
  const v = net.isIP(value);
  return v === 4 ? 'ipv4' : v === 6 ? 'ipv6' : null;
}

/** RFC1918 / loopback / link-local / documentation ranges that should not be sent to external TI. */
export function isPrivateIp(value: string): boolean {
  const version = net.isIP(value);
  if (version === 4) {
    const [a, b] = value.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 192 && b === 0) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    const lower = value.toLowerCase();
    return lower === '::1' || lower === '::' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80');
  }
  return false;
}

export function isDocumentationIp(value: string): boolean {
  if (net.isIP(value) !== 4) return false;
  const [a, b] = value.split('.').map(Number);
  return (
    (a === 192 && b === 0 && value.startsWith('192.0.2.')) ||
    (a === 198 && b === 51 && value.startsWith('198.51.100.')) ||
    (a === 203 && b === 0 && value.startsWith('203.0.113.'))
  );
}

export function normalizeObservableValue(type: ObservableType, value: string): string {
  switch (type) {
    case 'domain':
      return value.trim().toLowerCase().replace(/\.$/, '');
    case 'url':
      return value.trim();
    case 'email':
      return value.trim().toLowerCase();
    case 'sha256':
    case 'sha1':
    case 'md5':
      return value.trim().toLowerCase();
    case 'cve':
      return value.trim().toUpperCase();
    default:
      return value.trim();
  }
}

export function classifyIndicatorType(rawType: string | undefined, value: string): ObservableType | null {
  const type = (rawType || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const trimmed = value.trim();
  if (!trimmed) return null;

  if (type.includes('ipv4') || type === 'ip' || type === 'ips') return ipVersion(trimmed) === 'ipv4' ? 'ipv4' : null;
  if (type.includes('ipv6')) return ipVersion(trimmed) === 'ipv6' ? 'ipv6' : null;
  if (type.includes('domain') || type.includes('hostname')) return DOMAIN_RE.test(trimmed) ? 'domain' : null;
  if (type.includes('url') || type.includes('uri')) {
    try {
      const parsed = new URL(trimmed);
      return ['http:', 'https:'].includes(parsed.protocol) ? 'url' : null;
    } catch {
      return null;
    }
  }
  if (type.includes('sha256') || type === 'hash') {
    return /^[a-f0-9]{64}$/i.test(trimmed) ? 'sha256' : null;
  }
  if (type.includes('sha1')) return /^[a-f0-9]{40}$/i.test(trimmed) ? 'sha1' : null;
  if (type.includes('md5')) return /^[a-f0-9]{32}$/i.test(trimmed) ? 'md5' : null;
  if (type.includes('email')) return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed) ? 'email' : null;
  if (type === 'cve' || type.includes('vulnerability')) return CVE_RE.test(trimmed) ? 'cve' : null;

  // Fall back to value-based classification when the source type is exotic.
  if (net.isIP(trimmed)) return ipVersion(trimmed);
  if (HASH_RE.test(trimmed)) return trimmed.length === 64 ? 'sha256' : trimmed.length === 40 ? 'sha1' : 'md5';
  if (CVE_RE.test(trimmed)) return 'cve';
  if (/^https?:\/\//i.test(trimmed)) return 'url';
  if (DOMAIN_RE.test(trimmed)) return 'domain';
  return null;
}

export function dedupeObservables(observables: Observable[]): Observable[] {
  const seen = new Set<string>();
  const result: Observable[] = [];
  for (const observable of observables) {
    const normalized = normalizeObservableValue(observable.type, observable.value);
    if (!normalized) continue;
    const key = `${observable.type}:${normalized}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push({ ...observable, value: normalized });
  }
  return result;
}

export function isUpdatableObservableType(type: ObservableType): boolean {
  return ['ipv4', 'ipv6', 'domain'].includes(type);
}

function ipv4ToBigInt(ip: string): bigint {
  const parts = ip.split('.').map(Number);
  return parts.reduce((acc, part) => (acc << 8n) + BigInt(part), 0n);
}

function ipv6ToBigInt(ip: string): bigint {
  const [head, tail] = ip.split('::');
  const headParts = head ? head.split(':') : [];
  const tailParts = tail !== undefined && tail ? tail.split(':') : [];
  const missing = 8 - headParts.length - tailParts.length;
  const groups = [...headParts, ...Array(Math.max(0, missing)).fill('0'), ...tailParts];
  return groups.reduce((acc, group) => (acc << 16n) + BigInt(parseInt(group || '0', 16)), 0n);
}

/** Match an IP against a list of CIDRs or exact addresses. */
export function ipMatchesAllowlist(ip: string, allowlist: string[]): boolean {
  const version = net.isIP(ip);
  if (!version || allowlist.length === 0) return false;
  const target = version === 4 ? ipv4ToBigInt(ip) : ipv6ToBigInt(ip);
  for (const raw of allowlist) {
    const entry = raw.trim();
    if (!entry) continue;
    const [address, prefixRaw] = entry.split('/');
    if (!address) continue;
    const entryVersion = net.isIP(address);
    if (entryVersion !== version) continue;
    const maxPrefix = version === 4 ? 32 : 128;
    const prefix = prefixRaw === undefined ? maxPrefix : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) continue;
    const base = version === 4 ? ipv4ToBigInt(address) : ipv6ToBigInt(address);
    const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(maxPrefix - prefix);
    if ((target & mask) === (base & mask)) return true;
  }
  return false;
}

export function resolveAllowlistHost(host: string, allowlist: string[]): boolean {
  return net.isIP(host) ? ipMatchesAllowlist(host, allowlist) : allowlist.includes(host);
}

export function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
  return matches.map((url) => url.replace(/[.,;)]+$/, ''));
}

export function extractDomainsFromUrls(urls: string[]): string[] {
  const domains = new Set<string>();
  for (const url of urls) {
    try {
      const host = new URL(url).hostname;
      if (DOMAIN_RE.test(host)) domains.add(host.toLowerCase());
    } catch {
      /* ignore malformed */
    }
  }
  return [...domains];
}
