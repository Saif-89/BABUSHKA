import { config } from '../config';
import { bearerHeader, httpRequest } from './http';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

export interface HiveCase {
  title: string;
  description?: string;
  severity: number; // 1 low .. 4 critical
  tlp?: number; // 0 white .. 3 red
  tags?: string[];
  tasks?: Array<{ title: string; description?: string; group?: string; flag?: boolean }>;
  observables?: Array<{ dataType: string; data: string; message?: string; tags?: string[] }>;
}

export interface HiveCaseResult {
  caseId: string;
  caseNumber?: number;
  url?: string;
  raw: Record<string, unknown>;
}

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

export class TheHiveClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly apiStyle: string;
  private readonly organisation: string;
  private readonly verifyTls: boolean;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'url', config.env.thehive.url).replace(/\/$/, '');
    this.apiKey = ctx.secrets.apiKey || config.env.thehive.apiKey;
    this.apiStyle = s(ctx.settings, 'apiStyle', config.env.thehive.apiStyle) === 'v5' ? 'v5' : 'v4';
    this.organisation = s(ctx.settings, 'organisation', config.env.thehive.organisation);
    this.verifyTls = ctx.settings.verifyTls !== false;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.apiKey);
  }

  private prefix(): string {
    return this.apiStyle === 'v5' ? '/api/v1' : '/api';
  }

  private headers(): Record<string, string> {
    return {
      authorization: bearerHeader(this.apiKey),
      ...(this.organisation ? { 'x-organisation': this.organisation } : {}),
    };
  }

  private async request<T>(
    path: string,
    options: { method?: 'GET' | 'POST' | 'PATCH' | 'PUT'; json?: unknown } = {},
  ): Promise<T> {
    if (!this.isConfigured()) throw new Error('TheHive URL or API key is not configured');
    const response = await httpRequest({
      method: options.method ?? 'GET',
      url: `${this.baseUrl}${this.prefix()}${path}`,
      headers: this.headers(),
      json: options.json,
      verifyTls: this.verifyTls,
      timeoutMs: 20000,
      retries: 1,
    });
    return response.body as T;
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    const user = await this.request<Record<string, unknown>>('/user/current');
    return {
      ok: true,
      message: `TheHive ${this.apiStyle} reachable as ${String(user.userName ?? user.login ?? 'authenticated user')}`,
      details: { organisation: this.organisation || undefined, apiStyle: this.apiStyle },
    };
  }

  async createCase(input: HiveCase): Promise<HiveCaseResult> {
    const payload: Record<string, unknown> = {
      title: input.title.slice(0, 250),
      description: input.description ?? '',
      severity: input.severity,
      tlp: input.tlp ?? 2,
      tags: input.tags ?? [],
      flag: false,
      startDate: Date.now(),
    };
    const created = await this.request<Record<string, unknown>>('/case', { method: 'POST', json: payload });
    const caseId = String(created._id ?? created.id ?? '');
    if (!caseId) throw new Error('TheHive accepted the case but returned no case id');
    const rawNumber = created.number ?? created.caseId;
    const result: HiveCaseResult = {
      caseId,
      caseNumber: typeof rawNumber === 'number' ? rawNumber : undefined,
      url: `${this.baseUrl}/index.html#/cases/${caseId}/details`,
      raw: created,
    };
    for (const observable of input.observables ?? []) {
      await this.addObservable(caseId, observable).catch(() => undefined);
    }
    for (const task of input.tasks ?? []) {
      await this.addTask(caseId, task).catch(() => undefined);
    }
    return result;
  }

  async getCase(caseId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/case/${encodeURIComponent(caseId)}`);
  }

  async updateCase(caseId: string, fields: Record<string, unknown>): Promise<void> {
    await this.request(`/case/${encodeURIComponent(caseId)}`, { method: 'PATCH', json: fields });
  }

  async addObservable(
    caseId: string,
    observable: { dataType: string; data: string; message?: string; tags?: string[] },
  ): Promise<void> {
    const path = this.apiStyle === 'v5' ? `/case/${caseId}/observable` : `/case/${caseId}/artifact`;
    const payload =
      this.apiStyle === 'v5'
        ? { dataType: observable.dataType, data: observable.data, message: observable.message, tlp: 2, tags: observable.tags ?? [] }
        : { dataType: observable.dataType, data: observable.data, message: observable.message, tags: observable.tags ?? [] };
    await this.request(path, { method: 'POST', json: payload });
  }

  async addTask(
    caseId: string,
    task: { title: string; description?: string; group?: string; flag?: boolean },
  ): Promise<{ taskId: string }> {
    const created = await this.request<Record<string, unknown>>(`/case/${encodeURIComponent(caseId)}/task`, {
      method: 'POST',
      json: {
        title: task.title.slice(0, 200),
        description: task.description,
        group: task.group ?? 'default',
        flag: task.flag ?? false,
        status: 'Waiting',
      },
    });
    return { taskId: String(created._id ?? created.id ?? '') };
  }

  async addComment(caseId: string, message: string, taskId?: string): Promise<void> {
    if (this.apiStyle === 'v5') {
      await this.request(`/case/${encodeURIComponent(caseId)}/comment`, { method: 'POST', json: { message } });
      return;
    }
    // TheHive 4 stores case notes as logs attached to a case task (`POST /api/case/task/{taskId}/log`).
    let targetTaskId = taskId;
    if (!targetTaskId) {
      const created = await this.addTask(caseId, {
        title: 'Babushka investigation note',
        description: message.slice(0, 500),
        group: 'triage',
      });
      targetTaskId = created.taskId;
    }
    if (!targetTaskId) throw new Error('TheHive task creation returned no task id for the case note');
    await this.request(`/case/task/${encodeURIComponent(targetTaskId)}/log`, { method: 'POST', json: { message } });
  }
}

export function severityToHive(severity: string): number {
  switch (severity) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    default:
      return 1;
  }
}

/** TheHive artifact/observable data types differ from internal officer types. */
export function theHiveDataType(type: string): string {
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
    case 'cve':
      return 'other';
    default:
      return 'other';
  }
}
