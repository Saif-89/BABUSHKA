import { config } from '../config';
import { basicAuthHeader, httpRequest } from './http';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

const ALLOWED_INDEX_PATTERNS = [
  /^wazuh-alerts-\*$/,
  /^wazuh-archives-\*$/,
  /^wazuh-states-vulnerabilities-\*$/,
  /^wazuh-monitoring-\*$/,
  /^filebeat-\*$/,
];

export interface IndexerHit {
  id: string;
  index: string;
  source: Record<string, unknown>;
}

export interface IndexerSearchResult {
  total: number;
  hits: IndexerHit[];
  timedOut: boolean;
  tookMs: number;
}

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

export class WazuhIndexerClient {
  private readonly baseUrl: string;
  private readonly user: string;
  private readonly password: string;
  private readonly verifyTls: boolean;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'indexerUrl', config.env.wazuh.indexerUrl).replace(/\/$/, '');
    this.user = s(ctx.settings, 'indexerUser', config.env.wazuh.indexerUser);
    this.password = ctx.secrets.indexerPassword || config.env.wazuh.indexerPassword;
    this.verifyTls = ctx.settings.verifyTls !== false;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.user && this.password);
  }

  private async request<T>(path: string, options: { method?: 'GET' | 'POST'; json?: unknown } = {}): Promise<T> {
    if (!this.isConfigured()) throw new Error('Wazuh indexer URL or credentials are not configured');
    const response = await httpRequest({
      method: options.method ?? 'GET',
      url: `${this.baseUrl}${path}`,
      headers: { authorization: basicAuthHeader(this.user, this.password) },
      json: options.json,
      verifyTls: this.verifyTls,
      timeoutMs: 30000,
      retries: 1,
    });
    return response.body as T;
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    const info = await this.request<{ cluster_name?: string; version?: { number?: string } }>('/');
    return {
      ok: true,
      message: `Wazuh indexer ${info.version?.number ?? 'unknown'} reachable (${info.cluster_name ?? 'cluster'})`,
      details: { cluster: info.cluster_name, version: info.version?.number },
    };
  }

  /** Raw search used by threat hunting, where aggregations are required. */
  async searchRaw(indexPattern: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!ALLOWED_INDEX_PATTERNS.some((pattern) => pattern.test(indexPattern))) {
      throw new Error(`Index pattern not allowed: ${indexPattern}`);
    }
    return this.request<Record<string, unknown>>(`/${indexPattern}/_search`, { method: 'POST', json: body });
  }

  async search(
    indexPattern: string,
    options: {
      query?: Record<string, unknown>;
      size?: number;
      from?: number;
      sort?: Array<Record<string, unknown> | string>;
      source?: string[];
    } = {},
  ): Promise<IndexerSearchResult> {
    if (!ALLOWED_INDEX_PATTERNS.some((pattern) => pattern.test(indexPattern))) {
      throw new Error(`Index pattern not allowed: ${indexPattern}`);
    }
    const body = {
      size: Math.min(1000, Math.max(1, options.size ?? 100)),
      from: Math.max(0, options.from ?? 0),
      track_total_hits: true,
      ...(options.source ? { _source: options.source } : {}),
      ...(options.sort ? { sort: options.sort } : {}),
      query: options.query ?? { match_all: {} },
    };
    const started = Date.now();
    const response = await this.request<{
      hits?: { total?: { value?: number } | number; hits?: Array<{ _id: string; _index: string; _source: Record<string, unknown> }> };
      timed_out?: boolean;
    }>(`/${indexPattern}/_search`, { method: 'POST', json: body });
    const total = typeof response.hits?.total === 'number' ? response.hits.total : (response.hits?.total?.value ?? 0);
    return {
      total,
      hits: (response.hits?.hits ?? []).map((hit) => ({ id: hit._id, index: hit._index, source: hit._source })),
      timedOut: Boolean(response.timed_out),
      tookMs: Date.now() - started,
    };
  }
}

/** Resolve nested field names such as data.srcip defensively. */
export function readPath(source: Record<string, unknown>, path: string): unknown {
  return path.split('.').reduce<unknown>((current, key) => {
    if (current && typeof current === 'object') return (current as Record<string, unknown>)[key];
    return undefined;
  }, source);
}
