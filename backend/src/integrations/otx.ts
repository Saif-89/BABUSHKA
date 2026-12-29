import { config } from '../config';
import { classifyIndicatorType, normalizeObservableValue, type ObservableType } from '../utils/network';
import { httpRequest } from './http';
import { DEFAULT_SOURCE_CONFIDENCE, parseDateOrUndefined, type IntelSyncResult, type NormalizedIndicator } from './intelTypes';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

interface OtxPulse {
  id?: string;
  name?: string;
  description?: string;
  tags?: string[];
  modified?: string;
  created?: string;
  adversary?: string;
  malware_families?: string[];
  attack_ids?: Array<{ id?: string; name?: string }>;
  references?: string[];
  indicators?: Array<{
    id?: number;
    indicator?: string;
    type?: string;
    created?: string;
    title?: string;
    description?: string;
  }>;
}

interface OtxPulsePage {
  count?: number;
  next?: string | null;
  results?: OtxPulse[];
}

const OTX_TYPE_MAP: Record<string, ObservableType | undefined> = {
  ipv4: 'ipv4',
  ipv6: 'ipv6',
  domain: 'domain',
  hostname: 'domain',
  url: 'url',
  uri: 'url',
  'filehash-sha256': 'sha256',
  'filehash-sha1': 'sha1',
  'filehash-md5': 'md5',
  email: 'email',
  cve: 'cve',
};

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

function n(settings: Record<string, unknown>, key: string, fallback: number): number {
  const value = settings[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export class OtxClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'baseUrl', config.env.otx.baseUrl).replace(/\/$/, '');
    this.apiKey = ctx.secrets.apiKey || config.env.otx.apiKey;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl);
  }

  hasApiKey(): boolean {
    return Boolean(this.apiKey);
  }

  private headers(): Record<string, string> {
    return this.apiKey ? { 'x-otx-api-key': this.apiKey } : {};
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    if (!this.isConfigured()) throw new Error('OTX base URL is not configured');
    if (!this.apiKey) {
      // OTX serves indicator context without a key, but subscribed pulses and /user/me require one.
      // Measure the reachable public surface instead of reporting a fake authenticated state.
      const probe = await httpRequest({
        method: 'GET',
        url: `${this.baseUrl}/indicators/IPv4/8.8.8.8/general`,
        timeoutMs: 15000,
        retries: 1,
      });
      const body = probe.body as Record<string, unknown>;
      return {
        ok: true,
        message:
          'OTX public API reachable (unauthenticated indicator lookup); subscribed pulse sync requires an OTX API key',
        details: {
          authenticated: false,
          publicIndicatorLookup: true,
          pulseSync: false,
          probeIndicator: typeof body.indicator === 'string' ? body.indicator : undefined,
        },
      };
    }
    const response = await httpRequest({
      method: 'GET',
      url: `${this.baseUrl}/user/me`,
      headers: this.headers(),
      timeoutMs: 15000,
      retries: 1,
    });
    const body = response.body as Record<string, unknown>;
    return {
      ok: true,
      message: `OTX reachable as ${String(body.username ?? body.member_since ?? 'authenticated user')}`,
      details: { authenticated: true, publicIndicatorLookup: true, pulseSync: true, memberSince: body.member_since },
    };
  }

  async fetchPulses(options: {
    modifiedSince?: Date;
    page?: number;
    limit?: number;
    maxPages?: number;
    onIndicators?: (indicators: NormalizedIndicator[]) => Promise<void>;
  }): Promise<IntelSyncResult> {
    if (!this.hasApiKey()) {
      throw new Error('OTX API key is required for subscribed pulse sync; public indicator lookup works without a key');
    }
    const started = Date.now();
    const limit = Math.min(100, Math.max(1, options.limit ?? 50));
    const maxPages = Math.max(1, options.maxPages ?? 20);
    let page = options.page ?? 1;
    let fetched = 0;
    let normalized = 0;
    let skipped = 0;
    const errors: string[] = [];
    let lastModified: Date | undefined = options.modifiedSince;

    for (let pageIndex = 0; pageIndex < maxPages; pageIndex += 1) {
      const url = new URL(`${this.baseUrl}/pulses/subscribed`);
      url.searchParams.set('limit', String(limit));
      url.searchParams.set('page', String(page));
      if (options.modifiedSince) url.searchParams.set('modified_since', options.modifiedSince.toISOString());
      let pageData: OtxPulsePage;
      try {
        const response = await httpRequest({
          method: 'GET',
          url: url.toString(),
          headers: this.headers(),
          timeoutMs: 30000,
          retries: 2,
          retryDelayMs: 1000,
        });
        pageData = response.body as OtxPulsePage;
      } catch (err) {
        errors.push(`page ${page}: ${(err as Error).message}`);
        break;
      }
      const pulses = Array.isArray(pageData.results) ? pageData.results : [];
      fetched += pulses.length;
      const batch: NormalizedIndicator[] = [];
      for (const pulse of pulses) {
        const modified = parseDateOrUndefined(pulse.modified);
        if (modified && (!lastModified || modified > lastModified)) lastModified = modified;
        for (const indicator of pulse.indicators ?? []) {
          const type = OTX_TYPE_MAP[(indicator.type ?? '').toLowerCase()];
          const value = indicator.indicator?.trim();
          if (!type || !value) {
            skipped += 1;
            continue;
          }
          const validated = classifyIndicatorType(type, value);
          if (!validated) {
            skipped += 1;
            continue;
          }
          batch.push({
            type: validated,
            value: normalizeObservableValue(validated, value),
            source: 'otx',
            sourceId: indicator.id !== undefined ? String(indicator.id) : pulse.id,
            confidence: DEFAULT_SOURCE_CONFIDENCE,
            confidenceBasis: 'source_default',
            firstSeen: parseDateOrUndefined(indicator.created) ?? parseDateOrUndefined(pulse.created),
            lastSeen: modified,
            reference: pulse.id ? `https://otx.alienvault.com/pulse/${pulse.id}` : undefined,
            tags: [...(pulse.tags ?? []), ...(indicator.title ? [indicator.title] : [])].slice(0, 20),
            campaigns: pulse.adversary ? [pulse.adversary] : [],
            malwareFamilies: pulse.malware_families ?? [],
            raw: { pulseId: pulse.id, pulseName: pulse.name, indicatorType: indicator.type },
          });
        }
      }
      normalized += batch.length;
      if (batch.length > 0) await options.onIndicators?.(batch);
      if (!pageData.next) {
        page += 1;
        break;
      }
      page += 1;
    }

    return {
      source: 'otx',
      fetched,
      normalized,
      skipped,
      pages: page - 1,
      cursor: lastModified ? { modifiedSince: lastModified.toISOString() } : undefined,
      errors,
      durationMs: Date.now() - started,
    };
  }

  /** Look up a single observable at OTX. Results are context, never a block decision. */
  async lookupIndicator(type: string, value: string): Promise<Record<string, unknown>> {
    if (!this.isConfigured()) throw new Error('OTX base URL is not configured');
    const section =
      type === 'ipv4' ? 'IPv4' : type === 'ipv6' ? 'IPv6' : type === 'domain' ? 'domain' : type === 'url' ? 'url' : type === 'sha256' || type === 'sha1' || type === 'md5' ? 'file' : null;
    if (!section) throw new Error(`OTX does not support indicator type ${type}`);
    const encoded = type === 'url' ? encodeURIComponent(value) : encodeURIComponent(value);
    const response = await httpRequest({
      method: 'GET',
      url: `${this.baseUrl}/indicators/${section}/${encoded}/general`,
      headers: this.headers(),
      timeoutMs: 20000,
      retries: 1,
    });
    return response.body as Record<string, unknown>;
  }

  pageSizeFromSettings(ctx: Ctx): number {
    return n(ctx.settings, 'pageSize', 50);
  }
}
