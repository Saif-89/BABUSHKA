import { Setting } from '../models/platform';
import { httpRequest } from './http';
import type { Severity } from '../models/alerts';

export interface OsvVuln {
  id: string;
  aliases: string[];
  cve?: string;
  summary: string;
  details: string;
  severity: Severity;
  severitySource: string;
  fixedVersions: string[];
  published?: string;
  modified?: string;
  references: string[];
}

interface OsvRawSeverity {
  type?: string;
  score?: string;
}

interface OsvRawAffected {
  package?: { name?: string; ecosystem?: string };
  ranges?: Array<{ type?: string; events?: Array<{ introduced?: string; fixed?: string }> }>;
  ecosystem_specific?: { binaries?: Array<{ binary_name?: string; binary_version?: string }> };
}

export interface OsvRawVuln {
  id?: string;
  aliases?: string[];
  related?: string[];
  upstream?: string[];
  summary?: string;
  details?: string;
  severity?: OsvRawSeverity[];
  affected?: OsvRawAffected[];
  published?: string;
  modified?: string;
  references?: Array<{ url?: string }>;
}

const OSV_API = 'https://api.osv.dev/v1';
const CACHE_KEY = 'osv.vuln-cache';
const CACHE_TTL_MS = 3 * 24 * 60 * 60 * 1000;
const CACHE_MAX = 1800;

export function osvEcosystem(os: { platform?: string; version?: string; name?: string } | undefined): string | null {
  if (!os) return null;
  const platform = (os.platform ?? '').toLowerCase();
  const name = (os.name ?? '').toLowerCase();
  const version = String(os.version ?? '');
  if (platform === 'ubuntu' || name.includes('ubuntu')) {
    const match = version.match(/(\d{2})\.(\d{2})/);
    if (!match) return null;
    const release = `${match[1]}.${match[2]}`;
    return `${release}.04` === release ? null : `Ubuntu:${release}:LTS`;
  }
  if (platform === 'debian' || name.includes('debian')) {
    const major = version.match(/^(\d+)/)?.[1];
    return major ? `Debian:${major}` : null;
  }
  return null;
}

/** Minimal CVSS v3 base score calculator for vectors embedded in OSV records. */
function cvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [key, value] = part.split(':');
    if (key && value) metrics[key] = value;
  }
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.AV ?? ''] ?? null;
  const ac = { L: 0.77, H: 0.44 }[metrics.AC ?? ''] ?? null;
  const ui = { N: 0.85, R: 0.62 }[metrics.UI ?? ''] ?? null;
  const scopeChanged = metrics.S === 'C';
  const prTable = scopeChanged ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };
  const pr = prTable[metrics.PR as keyof typeof prTable] ?? null;
  const cia = { H: 0.56, L: 0.22, N: 0 } as Record<string, number>;
  const c = cia[metrics.C ?? ''];
  const i = cia[metrics.I ?? ''];
  const a = cia[metrics.A ?? ''];
  if (av === null || ac === null || ui === null || pr === null || c === undefined || i === undefined || a === undefined) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  const raw = scopeChanged ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  return Math.ceil(raw * 10) / 10;
}

function scoreToSeverity(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

function deriveSeverity(raw: OsvRawVuln): { severity: Severity; source: string } {
  const entries = Array.isArray(raw.severity) ? raw.severity : [];
  const ubuntu = entries.find((entry) => /ubuntu/i.test(entry.type ?? '') && entry.score);
  if (ubuntu?.score) {
    const value = ubuntu.score.toLowerCase();
    if (value === 'critical') return { severity: 'critical', source: 'Ubuntu security rating' };
    if (value === 'high') return { severity: 'high', source: 'Ubuntu security rating' };
    if (value === 'medium') return { severity: 'medium', source: 'Ubuntu security rating' };
    if (value === 'low' || value === 'negligible') return { severity: 'low', source: 'Ubuntu security rating' };
  }
  const cvss = entries
    .map((entry) => ({ vector: entry.score ?? '', source: entry.type ?? 'CVSS' }))
    .map((entry) => ({ ...entry, base: cvss3BaseScore(entry.vector) }))
    .filter((entry) => entry.base !== null)
    .sort((left, right) => (right.base ?? 0) - (left.base ?? 0))[0];
  if (cvss && cvss.base !== null) return { severity: scoreToSeverity(cvss.base), source: `${cvss.source} base score ${cvss.base}` };
  return { severity: 'medium', source: 'No severity in OSV record; defaulted to medium' };
}

/** dpkg-style Debian version comparison (epoch:upstream-revision, ~ sorts before end). */
export function compareDebianVersions(left: string, right: string): number {
  const parse = (value: string) => {
    let epoch = 0;
    let rest = value.trim();
    const colon = rest.indexOf(':');
    if (colon !== -1) {
      const candidate = Number(rest.slice(0, colon));
      if (Number.isInteger(candidate) && candidate >= 0) {
        epoch = candidate;
        rest = rest.slice(colon + 1);
      }
    }
    let revision = '';
    const dash = rest.lastIndexOf('-');
    if (dash !== -1) {
      revision = rest.slice(dash + 1);
      rest = rest.slice(0, dash);
    }
    return { epoch, upstream: rest, revision };
  };
  const order = (ch: string): number => {
    if (ch === '') return 0;
    if (ch === '~') return -1;
    if (/[A-Za-z]/.test(ch)) return ch.charCodeAt(0);
    return ch.charCodeAt(0) + 256;
  };
  const comparePart = (a: string, b: string): number => {
    let i = 0;
    let j = 0;
    while (i < a.length || j < b.length) {
      while ((i < a.length && !/[0-9]/.test(a[i] ?? '')) || (j < b.length && !/[0-9]/.test(b[j] ?? ''))) {
        const ca = i < a.length && !/[0-9]/.test(a[i] ?? '') ? a[i++] ?? '' : '';
        const cb = j < b.length && !/[0-9]/.test(b[j] ?? '') ? b[j++] ?? '' : '';
        const oa = order(ca);
        const ob = order(cb);
        if (oa !== ob) return oa - ob;
      }
      let na = '';
      let nb = '';
      while (i < a.length && /[0-9]/.test(a[i] ?? '')) na += a[i++];
      while (j < b.length && /[0-9]/.test(b[j] ?? '')) nb += b[j++];
      na = na.replace(/^0+/, '');
      nb = nb.replace(/^0+/, '');
      if (na.length !== nb.length) return na.length - nb.length;
      if (na !== nb) return na < nb ? -1 : 1;
    }
    return 0;
  };
  const pa = parse(left);
  const pb = parse(right);
  if (pa.epoch !== pb.epoch) return pa.epoch - pb.epoch;
  return comparePart(pa.upstream, pb.upstream) || comparePart(pa.revision, pb.revision);
}

function fixedFromAffected(raw: OsvRawVuln, ecosystem: string, packageName: string): string[] {
  const fixed: string[] = [];
  for (const affected of raw.affected ?? []) {
    const pkg = affected.package ?? {};
    if (pkg.ecosystem !== ecosystem || pkg.name !== packageName) continue;
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) fixed.push(event.fixed);
      }
    }
  }
  return fixed;
}

function cveOf(raw: OsvRawVuln): string | undefined {
  const aliases = Array.isArray(raw.aliases) ? raw.aliases : [];
  const fromAlias = aliases.map((alias) => alias.match(/^(?:UBUNTU-)?(CVE-\d{4}-\d+)$/i)?.[1]).find(Boolean);
  if (fromAlias) return fromAlias.toUpperCase();
  const id = raw.id ?? '';
  return id.match(/^(?:UBUNTU-)?(CVE-\d{4}-\d+)$/i)?.[1]?.toUpperCase();
}

/**
 * Normalise an OSV record into a finding-ready advisory. Only `fixed` events
 * from ranges of the matching ecosystem/package count as fix information;
 * Ubuntu's `ecosystem_specific.binaries` merely repeats the current binary
 * version and is never treated as a fix. When a fix is published through a
 * USN record the caller passes those versions in `extraFixed`.
 */
function toOsvVuln(
  raw: OsvRawVuln,
  ecosystem: string,
  packageName: string,
  installedVersion?: string,
  extraFixed: string[] = [],
): OsvVuln | null {
  if (!raw.id) return null;
  const candidates = new Set([...fixedFromAffected(raw, ecosystem, packageName), ...extraFixed]);
  const debianBased = /^(Ubuntu|Debian):/i.test(ecosystem);
  const fixed = [...candidates]
    .filter((version) => version && (!installedVersion || !debianBased || compareDebianVersions(version, installedVersion) > 0))
    .sort(debianBased ? compareDebianVersions : (a, b) => a.localeCompare(b));
  const severity = deriveSeverity(raw);
  const aliases = Array.isArray(raw.aliases) ? raw.aliases.filter((alias): alias is string => typeof alias === 'string') : [];
  return {
    id: raw.id,
    aliases,
    cve: cveOf(raw),
    summary: (raw.summary ?? '').slice(0, 400),
    details: (raw.details ?? raw.summary ?? '').slice(0, 6000),
    severity: severity.severity,
    severitySource: severity.source,
    fixedVersions: [...new Set(fixed)].slice(0, 6),
    published: raw.published,
    modified: raw.modified,
    references: (raw.references ?? []).map((reference) => reference.url).filter((url): url is string => Boolean(url)).slice(0, 5),
  };
}

export class OsvClient {
  private cache = new Map<string, { vuln: OsvRawVuln; fetchedAt: number }>();
  private loaded = false;
  private dirty = false;

  private async load(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    try {
      const doc = await Setting.findOne({ key: CACHE_KEY }).lean();
      const stored = doc?.value && typeof doc.value === 'object' ? (doc.value as Record<string, { vuln: OsvRawVuln; fetchedAt: number }>) : {};
      const now = Date.now();
      for (const [id, entry] of Object.entries(stored)) {
        if (entry?.vuln && now - Number(entry.fetchedAt ?? 0) < CACHE_TTL_MS) this.cache.set(id, entry);
      }
    } catch {
      // Cache is an optimisation only; a read failure must not block scanning.
    }
  }

  async flush(): Promise<void> {
    if (!this.dirty) return;
    this.dirty = false;
    try {
      const entries = [...this.cache.entries()].sort((left, right) => right[1].fetchedAt - left[1].fetchedAt).slice(0, CACHE_MAX);
      this.cache = new Map(entries);
      await Setting.updateOne({ key: CACHE_KEY }, { $set: { key: CACHE_KEY, value: Object.fromEntries(entries), description: 'OSV vulnerability detail cache (auto-managed)' } }, { upsert: true });
    } catch {
      // ignore cache persistence failures
    }
  }

  async queryBatch(ecosystem: string, packages: Array<{ name: string; version: string }>): Promise<Map<string, string[]>> {
    const result = new Map<string, string[]>();
    const chunkSize = 250;
    for (let index = 0; index < packages.length; index += chunkSize) {
      const chunk = packages.slice(index, index + chunkSize);
      const response = await httpRequest({
        method: 'POST',
        url: `${OSV_API}/querybatch`,
        json: { queries: chunk.map((entry) => ({ package: { name: entry.name, ecosystem }, version: entry.version })) },
        timeoutMs: 45000,
        retries: 2,
        retryDelayMs: 800,
        maxBytes: 8 * 1024 * 1024,
      });
      const body = response.body as { results?: Array<{ vulns?: Array<{ id?: string }> }> };
      const rows = Array.isArray(body.results) ? body.results : [];
      rows.forEach((row, rowIndex) => {
        const pkg = chunk[rowIndex];
        if (!pkg) return;
        const ids = (row.vulns ?? []).map((vuln) => vuln.id).filter((id): id is string => Boolean(id));
        if (ids.length > 0) result.set(`${pkg.name}@${pkg.version}`, ids);
      });
    }
    return result;
  }

  async fetchDetails(ids: string[], onProgress?: (done: number, total: number) => void): Promise<Map<string, OsvRawVuln>> {
    await this.load();
    const missing = ids.filter((id) => !this.cache.has(id));
    let done = 0;
    const worker = async () => {
      while (missing.length > 0) {
        const id = missing.shift();
        if (!id) break;
        try {
          const response = await httpRequest({ method: 'GET', url: `${OSV_API}/vulns/${encodeURIComponent(id)}`, timeoutMs: 20000, retries: 2, retryDelayMs: 600 });
          const raw = response.body as OsvRawVuln;
          if (raw?.id) {
            this.cache.set(id, { vuln: { ...raw, id }, fetchedAt: Date.now() });
            this.dirty = true;
          }
        } catch {
          // Leave uncached so a later scan retries the fetch.
        }
        done += 1;
        onProgress?.(done, done + missing.length);
      }
    };
    await Promise.all(Array.from({ length: Math.min(8, Math.max(1, missing.length)) }, () => worker()));
    const output = new Map<string, OsvRawVuln>();
    for (const id of ids) {
      const entry = this.cache.get(id);
      if (entry) output.set(id, entry.vuln);
    }
    await this.flush();
    return output;
  }
}

export interface BuildOsvResult {
  findings: Array<{ packageName: string; packageVersion: string; vuln: OsvVuln }>;
  usnRecordsUsed: number;
  skippedUsn: number;
  advisoriesWithoutFix: number;
}

export function buildOsvFindings(
  matches: Array<{ packageName: string; packageVersion: string; vuln: OsvRawVuln }>,
  ecosystem: string,
): BuildOsvResult {
  // USN records aggregate one or more CVEs and carry the published fixed
  // version for the distribution release. Map them onto the CVE advisories so
  // each finding is reported once with the right remediation.
  const usnFixes = new Map<string, string[]>();
  let usnRecordsUsed = 0;
  for (const match of matches) {
    const id = match.vuln.id ?? '';
    if (!id.startsWith('USN-')) continue;
    const references = [...(match.vuln.related ?? []), ...(match.vuln.upstream ?? [])];
    const cveIds = new Set<string>();
    for (const reference of references) {
      const cve = reference.match(/^(?:UBUNTU-)?(CVE-\d{4}-\d+)$/i)?.[1];
      if (cve) {
        cveIds.add(`UBUNTU-${cve.toUpperCase()}|${cve.toUpperCase()}`);
      }
    }
    if (cveIds.size === 0) continue;
    const fixes = fixedFromAffected(match.vuln, ecosystem, match.packageName);
    if (fixes.length === 0) continue;
    usnRecordsUsed += 1;
    for (const pair of cveIds) {
      const [ubuntuId, cveId] = pair.split('|');
      for (const vulnId of [ubuntuId, cveId]) {
        if (!vulnId) continue;
        const key = `${match.packageName}|${vulnId}`;
        usnFixes.set(key, [...new Set([...(usnFixes.get(key) ?? []), ...fixes])]);
      }
    }
  }
  const output: Array<{ packageName: string; packageVersion: string; vuln: OsvVuln }> = [];
  const seen = new Set<string>();
  let skippedUsn = 0;
  for (const match of matches) {
    const id = match.vuln.id ?? '';
    if (!id) continue;
    if (id.startsWith('USN-')) {
      skippedUsn += 1;
      continue;
    }
    const key = `${match.packageName}|${id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const extraFixed = usnFixes.get(key) ?? [];
    const vuln = toOsvVuln(match.vuln, ecosystem, match.packageName, match.packageVersion, extraFixed);
    if (vuln) output.push({ packageName: match.packageName, packageVersion: match.packageVersion, vuln });
  }
  return {
    findings: output,
    usnRecordsUsed,
    skippedUsn,
    advisoriesWithoutFix: output.filter((entry) => entry.vuln.fixedVersions.length === 0).length,
  };
}

export { toOsvVuln };
