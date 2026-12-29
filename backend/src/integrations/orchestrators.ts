import { config } from '../config';
import { hmacSha256 } from '../core/crypto';
import { bearerHeader, httpRequest } from './http';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

export interface TriggerResult {
  ok: boolean;
  status: number;
  providerExecutionId?: string;
  response: unknown;
  requestBody: unknown;
}

export class ShuffleClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly webhookUrl: string;
  private readonly secret: string;
  private readonly verifyTls: boolean;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'url', config.env.shuffle.url).replace(/\/$/, '');
    this.apiKey = ctx.secrets.apiKey || config.env.shuffle.apiKey;
    this.webhookUrl = s(ctx.settings, 'webhookUrl', config.env.shuffle.webhookUrl);
    this.secret = ctx.secrets.webhookSecret || ctx.secrets.ingestSecret || config.env.shuffle.ingestSecret;
    this.verifyTls = ctx.settings.verifyTls !== false;
  }

  isConfigured(): boolean {
    return Boolean(this.webhookUrl || (this.baseUrl && this.apiKey));
  }

  canTrigger(): boolean {
    return Boolean(this.webhookUrl);
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    if (!this.baseUrl || !this.apiKey) {
      if (this.webhookUrl) {
        return {
          ok: false,
          message: 'Only a webhook URL is configured; API-level verification requires SHUFFLE_URL and SHUFFLE_API_KEY',
        };
      }
      throw new Error('Shuffle URL and API key are not configured');
    }
    const response = await httpRequest({
      method: 'GET',
      url: `${this.baseUrl}/api/v1/workflows`,
      headers: { authorization: bearerHeader(this.apiKey) },
      verifyTls: this.verifyTls,
      timeoutMs: 15000,
      retries: 1,
    });
    const workflows = Array.isArray(response.body) ? response.body.length : undefined;
    return { ok: true, message: `Shuffle API reachable${workflows !== undefined ? ` (${workflows} workflows)` : ''}`, details: { workflows } };
  }

  async trigger(
    event: unknown,
    idempotencyKey: string,
    workflowName = 'babushka-alert-triage',
    executionId?: string,
  ): Promise<TriggerResult> {
    if (!this.webhookUrl) throw new Error('Shuffle webhook URL is not configured');
    const timestamp = new Date().toISOString();
    const signature = this.secret
      ? `sha256=${hmacSha256(this.secret, `${timestamp}.${idempotencyKey}.${JSON.stringify(event)}`)}`
      : '';
    const payload = {
      workflow: workflowName,
      idempotency_key: idempotencyKey,
      ...(executionId ? { execution_id: executionId } : {}),
      event,
    };
    const response = await httpRequest({
      method: 'POST',
      url: this.webhookUrl,
      headers: {
        'x-babushka-source': 'reactive-soc',
        'x-babushka-workflow': workflowName,
        'x-babushka-idempotency-key': idempotencyKey,
        'x-babushka-timestamp': timestamp,
        ...(signature ? { 'x-babushka-signature': signature } : {}),
        ...(this.apiKey ? { authorization: bearerHeader(this.apiKey) } : {}),
      },
      json: payload,
      verifyTls: this.verifyTls,
      timeoutMs: 30000,
      retries: 2,
    });
    const body = response.body as Record<string, unknown> | string;
    const providerExecutionId =
      body && typeof body === 'object'
        ? String(body.execution_id ?? body.executionId ?? body.id ?? '') || undefined
        : undefined;
    return {
      ok: true,
      status: response.status,
      providerExecutionId,
      response: body,
      requestBody: { workflow: workflowName, idempotency_key: idempotencyKey, execution_id: executionId },
    };
  }
}

export class TracecatClient {
  private readonly baseUrl: string;
  private readonly healthPath: string;
  private readonly serviceKey: string;
  private readonly alertWebhookUrl: string;
  private readonly webhookUrl: string;
  private readonly webhookSecret: string;
  private readonly webhookSecretHeader: string;
  private readonly verifyTls: boolean;

  constructor(ctx: Ctx) {
    this.baseUrl = s(ctx.settings, 'url', config.env.tracecat.url).replace(/\/$/, '');
    this.healthPath = s(ctx.settings, 'healthPath', config.env.tracecat.healthPath);
    this.serviceKey = ctx.secrets.serviceKey || config.env.tracecat.serviceKey;
    this.alertWebhookUrl = s(ctx.settings, 'alertWebhookUrl', config.env.tracecat.alertWebhookUrl);
    this.webhookUrl = s(ctx.settings, 'webhookUrl', config.env.tracecat.webhookUrl);
    this.webhookSecret = ctx.secrets.webhookSecret || config.env.tracecat.webhookSecret;
    this.webhookSecretHeader = s(
      ctx.settings,
      'webhookSecretHeader',
      config.env.tracecat.webhookSecretHeader,
    );
    this.verifyTls = ctx.settings.verifyTls !== false;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl);
  }

  /** True when a committed reactive alert-triage workflow webhook URL is configured. */
  alertWebhookConfigured(): boolean {
    return Boolean(this.alertWebhookUrl);
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    if (!this.baseUrl) throw new Error('Tracecat URL is not configured');
    const path = this.healthPath.startsWith('/') ? this.healthPath : `/${this.healthPath}`;
    const response = await httpRequest({
      method: 'GET',
      url: `${this.baseUrl}${path}`,
      headers: this.serviceKey ? { authorization: bearerHeader(this.serviceKey) } : {},
      verifyTls: this.verifyTls,
      timeoutMs: 10000,
      retries: 1,
    });
    return {
      ok: true,
      message: `Tracecat API reachable (HTTP ${response.status})`,
      details: { healthPath: path, response: typeof response.body === 'object' ? response.body : undefined },
    };
  }

  /** Trigger the committed reactive alert-triage workflow by its secret webhook URL. */
  async triggerAlertWorkflow(payload: unknown, idempotencyKey: string, workflowName = 'babushka-alert-triage'): Promise<TriggerResult> {
    if (!this.alertWebhookUrl) throw new Error('Tracecat alert webhook URL is not configured');
    const response = await httpRequest({
      method: 'POST',
      url: this.alertWebhookUrl,
      headers: {
        'x-babushka-idempotency-key': idempotencyKey,
        ...(this.webhookSecret ? { [this.webhookSecretHeader]: this.webhookSecret } : {}),
      },
      json: { ...(typeof payload === 'object' && payload !== null ? (payload as object) : { payload }), workflow: workflowName },
      verifyTls: this.verifyTls,
      timeoutMs: 30000,
      retries: 1,
    });
    const body = response.body as Record<string, unknown> | string;
    return {
      ok: true,
      status: response.status,
      providerExecutionId:
        body && typeof body === 'object'
          ? String(body.wf_exec_id ?? body.execution_id ?? body.workflow_id ?? body.id ?? '') || undefined
          : undefined,
      response: body,
      requestBody: { workflow: workflowName, idempotency_key: idempotencyKey },
    };
  }

  async triggerWorkflow(payload: unknown, idempotencyKey: string, workflowName = 'babushka-proactive'): Promise<TriggerResult> {
    if (!this.webhookUrl) throw new Error('Tracecat workflow webhook URL is not configured');
    const response = await httpRequest({
      method: 'POST',
      url: this.webhookUrl,
      headers: {
        'x-babushka-idempotency-key': idempotencyKey,
        ...(this.webhookSecret ? { [this.webhookSecretHeader]: this.webhookSecret } : {}),
      },
      json: { ...(typeof payload === 'object' && payload !== null ? (payload as object) : { payload }), workflow: workflowName },
      verifyTls: this.verifyTls,
      timeoutMs: 30000,
      retries: 1,
    });
    const body = response.body as Record<string, unknown> | string;
    return {
      ok: true,
      status: response.status,
      providerExecutionId:
        body && typeof body === 'object'
          ? String(body.workflow_id ?? body.execution_id ?? body.id ?? '') || undefined
          : undefined,
      response: body,
      requestBody: { workflow: workflowName, idempotency_key: idempotencyKey },
    };
  }
}
