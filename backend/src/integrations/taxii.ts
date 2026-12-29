import { config } from '../config';
import { parseStixPattern } from '../utils/stix';
import { normalizeObservableValue } from '../utils/network';
import { basicAuthHeader, bearerHeader, httpRequest } from './http';
import { DEFAULT_SOURCE_CONFIDENCE, parseDateOrUndefined, type IntelSyncResult, type NormalizedIndicator } from './intelTypes';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

interface TaxiiCollection {
  id: string;
  title?: string;
  description?: string;
  can_read?: boolean;
}

interface TaxiiApiRoot {
  title?: string;
  collections?: TaxiiCollection[];
}

interface TaxiiObjectPage {
  more?: boolean;
  next?: string;
  objects?: Array<Record<string, unknown>>;
}

const ACCEPT = 'application/taxii+json;version=2.1, application/taxii+json;version=2.0;q=0.9';

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/$/, '')}${path.startsWith('/') ? path : `/${path}`}`;
}

export class TaxiiClient {
  private readonly serverUrl: string;
  private readonly configuredApiRoot: string;
  readonly collectionId: string;
  private readonly username: string;
  private readonly password: string;
  private readonly token: string;
  private readonly verifyTls: boolean;

  constructor(ctx: Ctx) {
    this.serverUrl = s(ctx.settings, 'url', config.env.taxii.url).replace(/\/$/, '');
    this.configuredApiRoot = s(ctx.settings, 'apiRoot', config.env.taxii.apiRoot).replace(/\/$/, '');
    this.collectionId = s(ctx.settings, 'collectionId', config.env.taxii.collectionId);
    this.username = s(ctx.settings, 'username', config.env.taxii.username);
    this.password = ctx.secrets.password || config.env.taxii.password;
    this.token = ctx.secrets.token || config.env.taxii.token;
    this.verifyTls = ctx.settings.verifyTls !== false;
  }

  isConfigured(): boolean {
    return Boolean(this.serverUrl && this.collectionId);
  }

  private headers(): Record<string, string> {
    if (this.token) return { accept: ACCEPT, authorization: bearerHeader(this.token) };
    if (this.username && this.password) return { accept: ACCEPT, authorization: basicAuthHeader(this.username, this.password) };
    return { accept: ACCEPT };
  }

  private async getJson<T>(url: string): Promise<T> {
    const response = await httpRequest({
      method: 'GET',
      url,
      headers: this.headers(),
      timeoutMs: 30000,
      retries: 2,
      verifyTls: this.verifyTls,
    });
    return response.body as T;
  }

  /** Resolve the TAXII API root through the discovery endpoint when one is not configured. */
  async discover(): Promise<{ apiRoot: string; collections: TaxiiCollection[]; discovery?: Record<string, unknown> }> {
    if (this.configuredApiRoot) {
      const root = await this.getJson<TaxiiApiRoot>(this.configuredApiRoot);
      return { apiRoot: this.configuredApiRoot, collections: root.collections ?? [] };
    }
    if (!this.serverUrl) throw new Error('TAXII server URL is not configured');
    const discovery = await this.getJson<{ api_roots?: string[]; title?: string; default?: string }>(
      joinUrl(this.serverUrl, '/taxii2/'),
    );
    const apiRoot = discovery.default ?? discovery.api_roots?.[0];
    if (!apiRoot) throw new Error('TAXII discovery returned no API roots');
    const absoluteApiRoot = apiRoot.startsWith('http') ? apiRoot : joinUrl(this.serverUrl, apiRoot);
    const root = await this.getJson<TaxiiApiRoot>(absoluteApiRoot);
    return { apiRoot: absoluteApiRoot, collections: root.collections ?? [], discovery: discovery as Record<string, unknown> };
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    if (!this.serverUrl && !this.configuredApiRoot) throw new Error('TAXII server URL is not configured');
    const { apiRoot, collections } = await this.discover();
    const collection = collections.find((entry) => entry.id === this.collectionId);
    if (!collection) {
      return {
        ok: false,
        message: `TAXII API root reachable but collection "${this.collectionId}" was not found`,
        details: { apiRoot, collections: collections.map((entry) => ({ id: entry.id, title: entry.title })) },
      };
    }
    return {
      ok: true,
      message: `TAXII collection "${collection.title ?? collection.id}" reachable`,
      details: { apiRoot, collectionId: collection.id, collectionCount: collections.length },
    };
  }

  async fetchObjects(options: {
    addedAfter?: Date;
    limit?: number;
    maxPages?: number;
    onIndicators?: (indicators: NormalizedIndicator[]) => Promise<void>;
  }): Promise<IntelSyncResult> {
    if (!this.isConfigured()) throw new Error('TAXII server URL and collection id are not configured');
    const started = Date.now();
    const { apiRoot } = await this.discover();
    const limit = Math.min(1000, Math.max(1, options.limit ?? 500));
    const maxPages = Math.max(1, options.maxPages ?? 20);
    let next: string | undefined;
    let fetched = 0;
    let normalized = 0;
    let skipped = 0;
    let pages = 0;
    const errors: string[] = [];

    for (let pageIndex = 0; pageIndex < maxPages; pageIndex += 1) {
      const url = new URL(
        joinUrl(apiRoot, `/collections/${encodeURIComponent(this.collectionId)}/objects/`),
      );
      url.searchParams.set('limit', String(limit));
      if (options.addedAfter) url.searchParams.set('added_after', options.addedAfter.toISOString());
      if (next) url.searchParams.set('next', next);
      let page: TaxiiObjectPage;
      try {
        page = await this.getJson<TaxiiObjectPage>(url.toString());
      } catch (err) {
        errors.push(`objects page ${pageIndex + 1}: ${(err as Error).message}`);
        break;
      }
      pages += 1;
      const objects = Array.isArray(page.objects) ? page.objects : [];
      fetched += objects.length;

      const campaigns = new Map<string, string>();
      for (const object of objects) {
        if (object.type === 'campaign' && typeof object.id === 'string') {
          campaigns.set(object.id, String(object.name ?? object.id));
        }
      }

      const batch: NormalizedIndicator[] = [];
      for (const object of objects) {
        if (object.type !== 'indicator') continue;
        const pattern = typeof object.pattern === 'string' ? object.pattern : '';
        const parsed = parseStixPattern(pattern);
        if (!parsed.ok || !parsed.type || !parsed.value) {
          skipped += 1;
          continue;
        }
        const labels = Array.isArray(object.labels) ? object.labels.map(String) : [];
        const indicatorTypes = Array.isArray(object.indicator_types) ? object.indicator_types.map(String) : [];
        const campaignRefs = Array.isArray(object.campaigns) ? object.campaigns.map(String) : [];
        batch.push({
          type: parsed.type,
          value: normalizeObservableValue(parsed.type, parsed.value),
          source: 'taxii',
          sourceId: typeof object.id === 'string' ? object.id : undefined,
          confidence: typeof object.confidence === 'number' ? Math.max(0, Math.min(100, object.confidence)) : DEFAULT_SOURCE_CONFIDENCE,
          confidenceBasis: typeof object.confidence === 'number' ? 'source_reported' : 'source_default',
          firstSeen: parseDateOrUndefined(object.valid_from) ?? parseDateOrUndefined(object.created),
          lastSeen: parseDateOrUndefined(object.modified),
          expiresAt: parseDateOrUndefined(object.valid_until),
          reference: typeof object.id === 'string' ? object.id : undefined,
          tags: [...indicatorTypes, ...labels].slice(0, 20),
          campaigns: campaignRefs.map((id) => campaigns.get(id) ?? id),
          raw: { stixId: object.id, pattern, specVersion: object.spec_version },
        });
      }
      normalized += batch.length;
      if (batch.length > 0) await options.onIndicators?.(batch);
      if (!page.more || !page.next) break;
      next = page.next;
    }

    return {
      source: 'taxii',
      fetched,
      normalized,
      skipped,
      pages,
      errors,
      durationMs: Date.now() - started,
    };
  }
}
