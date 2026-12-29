import { isIP } from 'node:net';
import { config } from '../config';
import { basicAuthHeader, httpRequest } from './http';

export interface WazuhAgent {
  id: string;
  name: string;
  ip?: string;
  status: 'active' | 'disconnected' | 'never_connected' | 'pending' | 'unknown';
  version?: string;
  lastKeepAlive?: string;
  registerDate?: string;
  group?: string[];
  os?: { name?: string; version?: string; platform?: string; arch?: string };
}

export interface WazuhVulnerability {
  cve: string;
  severity?: string;
  cvss2?: number;
  cvss3?: number;
  packageName?: string;
  packageVersion?: string;
  architecture?: string;
  detectionTime?: string;
  published?: string;
  updated?: string;
  status?: string;
  title?: string;
  condition?: string;
}

export interface WazuhScaPolicy {
  policyId: string;
  name: string;
  description?: string;
  pass: number;
  fail: number;
  invalid: number;
  total: number;
  score: number;
  startScan?: string;
  endScan?: string;
}

export interface WazuhScaCheck {
  id: string;
  title: string;
  description?: string;
  rationale?: string;
  remediation?: string;
  compliance?: string[];
  result: 'passed' | 'failed' | 'invalid' | 'unknown';
  reason?: string;
  command?: string;
  file?: string;
  directory?: string;
  process?: string;
  references?: string;
}

interface WazuhEnvelope {
  data?: { affected_items?: unknown[]; total_affected_items?: number; failed_items?: unknown[]; affected?: unknown };
  error?: number;
  message?: string;
  items?: unknown[];
  totalItems?: number;
}

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

const tokenCache = new Map<string, { token: string; expiresAt: number }>();

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

function b(settings: Record<string, unknown>, key: string, fallback: boolean): boolean {
  const value = settings[key];
  return typeof value === 'boolean' ? value : fallback;
}

export class WazuhClient {
  private readonly baseUrl: string;
  private readonly user: string;
  private readonly password: string;
  private readonly verifyTls: boolean;
  private readonly timeoutMs: number;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'url', config.env.wazuh.url).replace(/\/$/, '');
    this.user = s(ctx.settings, 'apiUser', config.env.wazuh.user);
    this.password = ctx.secrets.apiPassword || config.env.wazuh.password;
    this.verifyTls = b(ctx.settings, 'verifyTls', config.env.wazuh.verifyTls);
    this.timeoutMs = 15000;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.user && this.password);
  }

  private cacheKey(): string {
    return `${this.baseUrl}|${this.user}`;
  }

  private async authenticate(force = false): Promise<string> {
    const key = this.cacheKey();
    const cached = tokenCache.get(key);
    if (!force && cached && cached.expiresAt > Date.now() + 5000) return cached.token;
    const response = await httpRequest({
      method: 'POST',
      url: `${this.baseUrl}/security/user/authenticate?raw=true`,
      headers: { authorization: basicAuthHeader(this.user, this.password) },
      timeoutMs: this.timeoutMs,
      verifyTls: this.verifyTls,
      retries: 1,
    });
    const token =
      typeof response.body === 'string' && response.body.trim().length > 0
        ? response.body.trim()
        : (response.body as { data?: { token?: string } })?.data?.token;
    if (!token) throw new Error('Wazuh authentication succeeded without returning a token');
    tokenCache.set(key, { token, expiresAt: Date.now() + 9 * 60 * 1000 });
    return token;
  }

  private async request<T = WazuhEnvelope>(
    path: string,
    options: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; query?: Record<string, string | number | undefined>; json?: unknown } = {},
  ): Promise<T> {
    if (!this.isConfigured()) throw new Error('Wazuh API credentials are not configured');
    const url = new URL(`${this.baseUrl}${path}`);
    for (const [key, value] of Object.entries(options.query ?? {})) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }
    const execute = async (forceAuth: boolean) => {
      const token = await this.authenticate(forceAuth);
      return httpRequest({
        method: options.method ?? 'GET',
        url: url.toString(),
        headers: { authorization: `Bearer ${token}` },
        json: options.json,
        timeoutMs: this.timeoutMs,
        verifyTls: this.verifyTls,
        retries: 1,
      });
    };
    let response;
    try {
      response = await execute(false);
    } catch (err) {
      if ((err as { status?: number }).status === 401) {
        response = await execute(true);
      } else {
        throw err;
      }
    }
    const body = response.body as WazuhEnvelope;
    if (body && typeof body === 'object' && typeof body.error === 'number' && body.error > 0) {
      const failed = (body.data?.failed_items ?? []) as Array<{ error?: { code?: number; message?: string }; id?: unknown }>;
      const reasons = failed
        .map((item) => (item?.error?.message ? `${item.error.message}${item.error.code ? ` (${item.error.code})` : ''}` : ''))
        .filter(Boolean);
      throw new Error(`Wazuh API error ${body.error}: ${reasons.join('; ') || body.message || 'unknown error'}`);
    }
    return body as T;
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    const info = await this.request<{ data?: { affected_items?: Array<Record<string, unknown>> } }>('/manager/info');
    const manager = info.data?.affected_items?.[0] ?? {};
    return {
      ok: true,
      message: `Wazuh manager ${String(manager.version ?? 'unknown')} reachable`,
      details: {
        version: manager.version,
        name: manager.name,
        cluster: manager.cluster,
        apiVersion: manager.api_version,
      },
    };
  }

  async agents(limit = 500): Promise<WazuhAgent[]> {
    const items: WazuhAgent[] = [];
    let offset = 0;
    for (let page = 0; page < 20; page += 1) {
      const response = await this.request<WazuhEnvelope>('/agents', {
        query: { limit, offset, select: 'id,name,ip,status,version,lastKeepAlive,dateAdd,group,os.name,os.version,os.platform,os.arch' },
      });
      const affected = (response.data?.affected_items ?? []) as Array<Record<string, unknown>>;
      for (const item of affected) {
        items.push({
          id: String(item.id),
          name: String(item.name ?? item.id),
          ip: typeof item.ip === 'string' ? item.ip : undefined,
          status: (item.status as WazuhAgent['status']) ?? 'unknown',
          version: typeof item.version === 'string' ? item.version : undefined,
          lastKeepAlive: typeof item.lastKeepAlive === 'string' ? item.lastKeepAlive : undefined,
          registerDate:
            typeof item.dateAdd === 'string'
              ? item.dateAdd
              : typeof item.registerDate === 'string'
                ? item.registerDate
                : undefined,
          group: Array.isArray(item.group) ? item.group.map(String) : undefined,
          os: item.os as WazuhAgent['os'],
        });
      }
      const total = response.data?.total_affected_items ?? 0;
      offset += affected.length;
      if (affected.length === 0 || offset >= total) break;
    }
    return items;
  }

  async agentSummary(): Promise<Record<string, number>> {
    const response = await this.request<{ data?: { connection?: Record<string, number>; configuration?: Record<string, number> } }>(
      '/agents/summary/status',
    );
    return { ...(response.data?.connection ?? {}), ...(response.data?.configuration ?? {}) };
  }

  async osInventory(agentId: string): Promise<Record<string, unknown> | null> {
    const response = await this.request<WazuhEnvelope>(`/syscollector/${agentId}/os`);
    const item = (response.data?.affected_items ?? [])[0];
    return item && typeof item === 'object' ? (item as Record<string, unknown>) : null;
  }

  async packages(agentId: string, max = 5000): Promise<Array<{ name: string; version: string; vendor?: string; architecture?: string }>> {
    const packages: Array<{ name: string; version: string; vendor?: string; architecture?: string }> = [];
    let offset = 0;
    const limit = 500;
    while (packages.length < max) {
      const response = await this.request<WazuhEnvelope>(`/syscollector/${agentId}/packages`, { query: { limit, offset } });
      const affected = (response.data?.affected_items ?? []) as Array<Record<string, unknown>>;
      for (const item of affected) {
        const name = typeof item.name === 'string' ? item.name : '';
        if (!name) continue;
        packages.push({
          name,
          version: String(item.version ?? ''),
          vendor: typeof item.vendor === 'string' ? item.vendor : undefined,
          architecture: typeof item.architecture === 'string' ? item.architecture : undefined,
        });
      }
      const total = response.data?.total_affected_items ?? 0;
      offset += affected.length;
      if (affected.length === 0 || offset >= total) break;
    }
    return packages;
  }

  async ports(agentId: string): Promise<Array<{ protocol: string; localIp: string; localPort: number; state: string; process?: string }>> {
    const response = await this.request<WazuhEnvelope>(`/syscollector/${agentId}/ports`, { query: { limit: 500 } });
    const affected = (response.data?.affected_items ?? []) as Array<Record<string, unknown>>;
    return affected
      .map((item) => ({
        protocol: String(item.protocol ?? ''),
        localIp: String(item.local_ip ?? ''),
        localPort: Number(item.local_port ?? 0),
        state: String(item.state ?? ''),
        process: typeof item.process === 'string' ? item.process : undefined,
      }))
      .filter((port) => Number.isFinite(port.localPort));
  }

  /**
   * Wazuh 4.8+ exposes vulnerabilities through the vulnerability-detection module.
   * Older or disconnected managers may not; the adapter reports the failure instead
   * of fabricating an empty result.
   */
  async vulnerabilities(agentId: string, max = 2000): Promise<WazuhVulnerability[]> {
    const vulnerabilities: WazuhVulnerability[] = [];
    let offset = 0;
    const limit = 500;
    while (vulnerabilities.length < max) {
      const response = await this.request<WazuhEnvelope>(`/vulnerability/${agentId}`, { query: { limit, offset } });
      const affected = (response.data?.affected_items ?? []) as Array<Record<string, unknown>>;
      for (const item of affected) {
        const cve = typeof item.cve === 'string' ? item.cve : '';
        if (!cve) continue;
        vulnerabilities.push({
          cve,
          severity: typeof item.severity === 'string' ? item.severity : undefined,
          cvss2: Number(item.cvss2_score ?? NaN) || undefined,
          cvss3: Number(item.cvss3_score ?? NaN) || undefined,
          packageName: typeof item.name === 'string' ? item.name : undefined,
          packageVersion: typeof item.version === 'string' ? item.version : undefined,
          architecture: typeof item.architecture === 'string' ? item.architecture : undefined,
          detectionTime: typeof item.detection_time === 'string' ? item.detection_time : undefined,
          published: typeof item.published === 'string' ? item.published : undefined,
          updated: typeof item.updated === 'string' ? item.updated : undefined,
          status: typeof item.status === 'string' ? item.status : undefined,
          title: typeof item.title === 'string' ? item.title : undefined,
          condition: typeof item.condition === 'string' ? item.condition : undefined,
        });
      }
      const total = response.data?.total_affected_items ?? 0;
      offset += affected.length;
      if (affected.length === 0 || offset >= total) break;
    }
    return vulnerabilities;
  }

  async scaPolicies(agentId: string): Promise<WazuhScaPolicy[]> {
    const response = await this.request<WazuhEnvelope>(`/sca/${agentId}`, { query: { limit: 100 } });
    const affected = (response.data?.affected_items ?? []) as Array<Record<string, unknown>>;
    return affected.map((item) => ({
      policyId: String(item.policy_id ?? item.policyId ?? ''),
      name: String(item.name ?? 'Unnamed policy'),
      description: typeof item.description === 'string' ? item.description : undefined,
      pass: Number(item.pass ?? 0),
      fail: Number(item.fail ?? 0),
      invalid: Number(item.invalid ?? 0),
      total: Number(item.total_checks ?? item.total ?? 0),
      score: Number(item.score ?? 0),
      startScan: typeof item.start_scan === 'string' ? item.start_scan : undefined,
      endScan: typeof item.end_scan === 'string' ? item.end_scan : undefined,
    }));
  }

  async scaChecks(agentId: string, policyId: string, max = 2000): Promise<WazuhScaCheck[]> {
    const checks: WazuhScaCheck[] = [];
    let offset = 0;
    const limit = 500;
    while (checks.length < max) {
      const response = await this.request<WazuhEnvelope>(`/sca/${agentId}/checks/${encodeURIComponent(policyId)}`, {
        query: { limit, offset },
      });
      const affected = (response.data?.affected_items ?? []) as Array<Record<string, unknown>>;
      for (const item of affected) {
        const def = (item.check as Record<string, unknown> | undefined) ?? item;
        const result = String(item.result ?? def.result ?? '').toLowerCase();
        const compliance = def.compliance;
        checks.push({
          id: String(def.id ?? item.id ?? ''),
          title: String(def.title ?? item.title ?? def.id ?? 'Unnamed check'),
          description: typeof def.description === 'string' ? def.description : undefined,
          rationale: typeof def.rationale === 'string' ? def.rationale : undefined,
          remediation: typeof def.remediation === 'string' ? def.remediation : undefined,
          compliance: Array.isArray(compliance)
            ? Array.from(new Set(compliance
                .map((entry) => {
                  if (entry && typeof entry === 'object' && 'key' in entry) return String((entry as { key?: unknown }).key ?? '').trim();
                  return String(entry).trim();
                })
                .filter(Boolean)))
            : typeof compliance === 'string'
              ? compliance.split(',').map((entry) => entry.trim()).filter(Boolean)
              : undefined,
          result: result === 'passed' || result === 'failed' ? result : result === 'invalid' || result === 'not applicable' ? 'invalid' : 'unknown',
          reason: typeof item.reason === 'string' ? item.reason : undefined,
          command: typeof def.command === 'string' ? def.command : undefined,
          file: typeof def.file === 'string' ? def.file : undefined,
          directory: typeof def.directory === 'string' ? def.directory : undefined,
          process: typeof def.process === 'string' ? def.process : undefined,
          references: typeof def.references === 'string' ? def.references : undefined,
        });
      }
      const total = response.data?.total_affected_items ?? 0;
      offset += affected.length;
      if (affected.length === 0 || offset >= total) break;
    }
    return checks;
  }

  async runActiveResponse(command: string, agents: string[], args: string[] = []): Promise<Record<string, unknown>> {
    // Wazuh 4.x takes the target agent list as a query parameter, not in the JSON body.
    // Built-in active responses such as firewall-drop read the offender from alert.data.srcip,
    // so expose an IP argument as the synthetic alert payload Wazuh's API normally forwards.
    const payload: { command: string; arguments: string[]; alert?: { data: { srcip: string } } } = { command, arguments: args };
    const srcip = args.find((value) => isIP(value) !== 0);
    if (srcip) payload.alert = { data: { srcip } };
    const response = await this.request<{ data?: Record<string, unknown>; message?: string }>('/active-response', {
      method: 'PUT',
      query: { wait_for_complete: 'true', agents_list: agents.join(',') },
      json: payload,
    });
    return (response.data ?? {}) as Record<string, unknown>;
  }

  async managerStatus(): Promise<Record<string, unknown>> {
    const response = await this.request<{ data?: { affected_items?: Array<Record<string, unknown>> } }>('/manager/status');
    return response.data?.affected_items?.[0] ?? {};
  }
}
