import { config } from '../config';
import { bearerHeader, httpRequest } from './http';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

interface CortexJob {
  id?: string;
  status?: string;
  report?: Record<string, unknown>;
  errorMessage?: string;
}

const TERMINAL_FAILURE = new Set(['Failure', 'Deleted']);

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

export class CortexClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly verifyTls: boolean;
  readonly defaultAnalyzer: string;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'url', config.env.cortex.url).replace(/\/$/, '');
    this.apiKey = ctx.secrets.apiKey || config.env.cortex.apiKey;
    this.verifyTls = ctx.settings.verifyTls !== false;
    this.defaultAnalyzer = s(ctx.settings, 'defaultAnalyzer', config.env.cortex.defaultAnalyzer);
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.apiKey);
  }

  private async request<T>(path: string, options: { method?: 'GET' | 'POST'; json?: unknown } = {}): Promise<T> {
    if (!this.isConfigured()) throw new Error('Cortex URL or API key is not configured');
    const response = await httpRequest({
      method: options.method ?? 'GET',
      url: `${this.baseUrl}/api${path}`,
      headers: { authorization: bearerHeader(this.apiKey) },
      json: options.json,
      verifyTls: this.verifyTls,
      timeoutMs: 20000,
      retries: 1,
    });
    return response.body as T;
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    const analyzers = await this.request<Array<Record<string, unknown>>>('/analyzer');
    return {
      ok: true,
      message: `Cortex reachable with ${Array.isArray(analyzers) ? analyzers.length : 0} analyzers`,
      details: { analyzers: Array.isArray(analyzers) ? analyzers.length : 0 },
    };
  }

  async listAnalyzers(): Promise<Array<{ id: string; name: string; dataTypes: string[] }>> {
    const analyzers = await this.request<Array<Record<string, unknown>>>('/analyzer');
    return (Array.isArray(analyzers) ? analyzers : []).map((analyzer) => ({
      id: String(analyzer.id ?? analyzer._id ?? ''),
      name: String(analyzer.name ?? ''),
      dataTypes: Array.isArray(analyzer.dataTypeList) ? analyzer.dataTypeList.map(String) : [],
    }));
  }

  async runAnalyzer(
    analyzerId: string,
    input: { data: string; dataType: string; tlp?: number; message?: string },
    poll: { intervalMs?: number; timeoutMs?: number } = {},
  ): Promise<{ status: string; report?: Record<string, unknown>; jobId?: string }> {
    const initial = await this.request<CortexJob>(`/analyzer/${encodeURIComponent(analyzerId)}/run`, {
      method: 'POST',
      json: {
        data: input.data,
        dataType: input.dataType,
        tlp: input.tlp ?? 2,
        message: input.message ?? 'Babushka observable analysis',
      },
    });
    let job = initial;
    const jobId = initial.id ?? (initial as { _id?: string })._id;
    if (jobId && job.status !== 'Success') {
      const deadline = Date.now() + (poll.timeoutMs ?? 60000);
      while (Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, poll.intervalMs ?? 2000));
        job = await this.request<CortexJob>(`/job/${encodeURIComponent(jobId)}`);
        if (job.status === 'Success' || TERMINAL_FAILURE.has(job.status ?? '')) break;
      }
    }
    // Cortex 3 keeps the analyzer report out of the plain /job/:id document and
    // serves it from /job/:id/report. Fetch it explicitly so callers get the
    // taxonomy summary instead of an empty report.
    if (jobId && job.status === 'Success' && !job.report) {
      try {
        const withReport = await this.request<CortexJob>(`/job/${encodeURIComponent(jobId)}/report`);
        if (withReport.report) job = { ...job, report: withReport.report };
      } catch {
        // Keep the successful status even if the report endpoint is unavailable.
      }
    }
    return { status: job.status ?? (job.report ? 'Success' : 'Unknown'), report: job.report, jobId: jobId ? String(jobId) : undefined };
  }
}

export function cortexDataType(type: string): string {
  switch (type) {
    case 'ipv4':
    case 'ipv6':
      return 'ip';
    case 'domain':
      return 'domain';
    case 'url':
      return 'url';
    case 'sha256':
    case 'sha1':
    case 'md5':
      return 'hash';
    case 'email':
      return 'mail';
    default:
      return 'other';
  }
}
