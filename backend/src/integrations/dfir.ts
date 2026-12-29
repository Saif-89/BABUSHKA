import { config } from '../config';
import { bearerHeader, httpRequest } from './http';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

export interface DfirClientInfo {
  id: string;
  hostname: string;
  system: string;
  release: string;
  architecture: string;
  fqdn: string;
  ip: string;
  labels: string[];
  agentVersion: string;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  lastInterrogateFlowId: string | null;
}

export interface DfirFlow {
  flowId: string;
  clientId: string;
  state: string;
  artifacts: string[];
  creator: string;
  createdAt: unknown;
  startedAt: unknown;
  completedAt: unknown;
  totalCollectedRows: number | null;
}

export interface DfirCollection {
  id: string;
  clientId: string;
  artifact: string;
  flowId: string;
  state: string;
  createdAt: string;
  requestedBy: string;
  reason: string;
  updatedAt?: string;
  totalCollectedRows?: number | null;
}

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' && value ? value : fallback;
}

/**
 * Client for the Babushka DFIR wrapper in front of the Velociraptor server.
 * The wrapper only allows fixed queries and an allow-listed set of collection
 * artifacts; this client never sends raw VQL.
 */
export class DfirClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly verifyTls: boolean;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'url', config.env.dfir.url).replace(/\/$/, '');
    this.token = ctx.secrets.token || ctx.secrets.apiKey || config.env.dfir.token;
    this.verifyTls = ctx.settings.verifyTls !== false;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.token);
  }

  private async request<T>(
    path: string,
    options: { method?: 'GET' | 'POST'; json?: unknown; timeoutMs?: number } = {},
  ): Promise<T> {
    if (!this.isConfigured()) throw new Error('DFIR URL or token is not configured');
    const response = await httpRequest({
      method: options.method ?? 'GET',
      url: `${this.baseUrl}${path}`,
      headers: { authorization: bearerHeader(this.token) },
      json: options.json,
      verifyTls: this.verifyTls,
      timeoutMs: options.timeoutMs ?? 60000,
      retries: 1,
    });
    return response.body as T;
  }

  async health(): Promise<{ ok: boolean; velociraptor: boolean; detail?: string }> {
    const body = await this.request<{ status?: string; velociraptor?: boolean; detail?: string }>('/healthz', {
      timeoutMs: 20000,
    });
    return { ok: body.status === 'ok', velociraptor: body.velociraptor === true, detail: body.detail };
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    const health = await this.health();
    const clients = await this.listClients();
    return {
      ok: health.ok && health.velociraptor,
      message: `Velociraptor DFIR API reachable (${clients.length} client${clients.length === 1 ? '' : 's'})`,
      details: { velociraptor: health.velociraptor, clients: clients.length },
    };
  }

  async listClients(): Promise<DfirClientInfo[]> {
    const body = await this.request<{ clients?: DfirClientInfo[] }>('/clients');
    return Array.isArray(body.clients) ? body.clients : [];
  }

  async listArtifacts(): Promise<Array<{ name: string; label: string; category: string }>> {
    const body = await this.request<{ artifacts?: Array<{ name: string; label: string; category: string }> }>('/artifacts');
    return Array.isArray(body.artifacts) ? body.artifacts : [];
  }

  async listFlows(clientId: string): Promise<DfirFlow[]> {
    const body = await this.request<{ flows?: DfirFlow[] }>(`/flows?clientId=${encodeURIComponent(clientId)}`);
    return Array.isArray(body.flows) ? body.flows : [];
  }

  async listCollections(clientId?: string): Promise<DfirCollection[]> {
    const body = await this.request<{ collections?: DfirCollection[] }>(
      `/collections${clientId ? `?clientId=${encodeURIComponent(clientId)}` : ''}`,
    );
    return Array.isArray(body.collections) ? body.collections : [];
  }

  async collect(input: {
    clientId: string;
    artifact: string;
    waitMs?: number;
    reason?: string;
    requestedBy?: string;
  }): Promise<{ collection: DfirCollection; results: unknown[] | null; rowCount: number }> {
    return this.request('/collect', {
      method: 'POST',
      json: {
        clientId: input.clientId,
        artifact: input.artifact,
        waitMs: input.waitMs ?? 15000,
        reason: input.reason ?? '',
        requestedBy: input.requestedBy ?? 'babushka',
      },
      timeoutMs: 90000,
    });
  }

  async collectionResults(id: string, limit = 500): Promise<{ collection: DfirCollection; rows: unknown[]; rowCount: number }> {
    return this.request(`/collections/${encodeURIComponent(id)}/results?limit=${limit}`, { timeoutMs: 60000 });
  }
}
