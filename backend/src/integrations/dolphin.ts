import { config } from '../config';
import { httpRequest } from './http';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface ChatResult {
  content: string;
  model: string;
  provider: string;
  durationMs: number;
  tokenUsage?: { prompt?: number; completion?: number; total?: number };
  raw: unknown;
}

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

function n(settings: Record<string, unknown>, key: string, fallback: number): number {
  const value = settings[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export class DolphinClient {
  private readonly provider: 'ollama' | 'openai';
  private readonly baseUrl: string;
  private readonly model: string;
  private readonly apiKey: string;
  private readonly numCtx: number;
  private readonly temperature: number;
  private readonly timeoutMs: number;

  constructor(ctx: Ctx) {
    this.provider = s(ctx.settings, 'provider', config.env.dolphin.provider) === 'openai' ? 'openai' : 'ollama';
    this.baseUrl = s(ctx.settings, 'baseUrl', config.env.dolphin.baseUrl).replace(/\/$/, '');
    this.model = s(ctx.settings, 'model', config.env.dolphin.model);
    this.apiKey = ctx.secrets.apiKey || config.env.dolphin.apiKey;
    this.numCtx = n(ctx.settings, 'numCtx', config.env.dolphin.numCtx);
    this.temperature = n(ctx.settings, 'temperature', config.env.dolphin.temperature);
    this.timeoutMs = config.ai.timeoutMs;
  }

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.model);
  }

  async testConnection(): Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }> {
    if (!this.isConfigured()) throw new Error('Local AI base URL or model is not configured');
    if (this.provider === 'ollama') {
      const response = await httpRequest({
        method: 'GET',
        url: `${this.baseUrl}/api/tags`,
        timeoutMs: 10000,
        retries: 1,
      });
      const models = (response.body as { models?: Array<{ name?: string }> })?.models ?? [];
      const names = models.map((entry) => entry.name ?? '');
      const available = names.includes(this.model) || names.some((name) => name.startsWith(`${this.model.split(':')[0]}:`));
      if (!available) {
        return {
          ok: false,
          message: `Ollama reachable but model "${this.model}" is not installed (available: ${names.slice(0, 8).join(', ') || 'none'})`,
          details: { provider: 'ollama', models: names.slice(0, 50), requestedModel: this.model },
        };
      }
      return {
        ok: true,
        message: `Ollama reachable, model ${this.model} installed`,
        details: { provider: 'ollama', models: names.length, requestedModel: this.model },
      };
    }
    const response = await httpRequest({
      method: 'GET',
      url: `${this.baseUrl}/v1/models`,
      headers: this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {},
      timeoutMs: 10000,
      retries: 1,
    });
    const models = (response.body as { data?: Array<{ id?: string }> })?.data ?? [];
    const names = models.map((entry) => entry.id ?? '');
    return {
      ok: names.length === 0 || names.includes(this.model),
      message:
        names.length === 0 || names.includes(this.model)
          ? `OpenAI-compatible runtime reachable (${this.baseUrl})`
          : `Runtime reachable but model "${this.model}" is not listed`,
      details: { provider: 'openai', models: names.slice(0, 50), requestedModel: this.model },
    };
  }

  async chat(messages: ChatMessage[], options: { jsonSchema?: Record<string, unknown> } = {}): Promise<ChatResult> {
    if (!this.isConfigured()) throw new Error('Local AI runtime is not configured');
    const started = Date.now();

    if (this.provider === 'ollama') {
      const response = await httpRequest({
        method: 'POST',
        url: `${this.baseUrl}/api/chat`,
        json: {
          model: this.model,
          messages,
          stream: false,
          think: false,
          keep_alive: '10m',
          options: { temperature: this.temperature, num_ctx: this.numCtx },
          ...(options.jsonSchema ? { format: options.jsonSchema } : {}),
        },
        timeoutMs: this.timeoutMs,
        retries: 0,
      });
      const body = response.body as {
        message?: { content?: string };
        model?: string;
        prompt_eval_count?: number;
        eval_count?: number;
      };
      const content = body.message?.content ?? '';
      if (!content) throw new Error('Local model returned an empty response');
      return {
        content,
        model: body.model ?? this.model,
        provider: 'ollama',
        durationMs: Date.now() - started,
        tokenUsage: {
          prompt: body.prompt_eval_count,
          completion: body.eval_count,
          total: (body.prompt_eval_count ?? 0) + (body.eval_count ?? 0) || undefined,
        },
        raw: body,
      };
    }

    const response = await httpRequest({
      method: 'POST',
      url: `${this.baseUrl}/v1/chat/completions`,
      headers: this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {},
      json: {
        model: this.model,
        messages,
        temperature: this.temperature,
        stream: false,
        ...(options.jsonSchema
          ? {
              response_format: {
                type: 'json_schema',
                json_schema: { name: 'security_analysis', strict: true, schema: options.jsonSchema },
              },
            }
          : {}),
      },
      timeoutMs: this.timeoutMs,
      retries: 0,
    });
    const body = response.body as {
      model?: string;
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
    };
    const content = body.choices?.[0]?.message?.content ?? '';
    if (!content) throw new Error('Local model returned an empty response');
    return {
      content,
      model: body.model ?? this.model,
      provider: 'openai',
      durationMs: Date.now() - started,
      tokenUsage: {
        prompt: body.usage?.prompt_tokens,
        completion: body.usage?.completion_tokens,
        total: body.usage?.total_tokens,
      },
      raw: body,
    };
  }
}
