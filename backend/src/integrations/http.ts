import { Agent, type Dispatcher } from 'undici';
import { logger } from '../core/logger';

export interface HttpRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  url: string;
  headers?: Record<string, string>;
  json?: unknown;
  body?: string | Buffer;
  timeoutMs?: number;
  retries?: number;
  retryDelayMs?: number;
  verifyTls?: boolean;
  maxBytes?: number;
  signal?: AbortSignal;
}

export interface HttpResponse {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  body: unknown;
  text: string;
  durationMs: number;
  truncated: boolean;
}

export class HttpError extends Error {
  readonly status?: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly bodySnippet?: string;

  constructor(message: string, options: { status?: number; code: string; retryable?: boolean; bodySnippet?: string }) {
    super(message);
    this.name = 'HttpError';
    this.status = options.status;
    this.code = options.code;
    this.retryable = options.retryable ?? false;
    this.bodySnippet = options.bodySnippet;
  }
}

const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRetryAfter(value: string | undefined): number | null {
  if (!value) return null;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.min(30000, Math.max(0, seconds * 1000));
  const date = Date.parse(value);
  if (Number.isFinite(date)) return Math.min(30000, Math.max(0, date - Date.now()));
  return null;
}

/** Single hardened HTTP client used by every integration adapter. */
export async function httpRequest(options: HttpRequestOptions): Promise<HttpResponse> {
  const {
    method = 'GET',
    url,
    headers = {},
    json,
    body,
    timeoutMs = 15000,
    retries = 2,
    retryDelayMs = 500,
    verifyTls = true,
    maxBytes = 8 * 1024 * 1024,
  } = options;

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new HttpError(`Invalid URL: ${url}`, { code: 'invalid_url' });
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new HttpError('Only http(s) URLs are supported', { code: 'invalid_protocol' });
  }

  const dispatcher: Dispatcher = new Agent({
    connect: { rejectUnauthorized: verifyTls, timeout: Math.min(timeoutMs, 15000) },
    headersTimeout: timeoutMs,
    bodyTimeout: timeoutMs,
  });

  const payload = json !== undefined ? JSON.stringify(json) : body;
  const requestHeaders: Record<string, string> = {
    accept: 'application/json',
    'user-agent': 'Babushka/1.0 (+security-operations-platform)',
    ...headers,
    ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
  };

  let lastError: HttpError | null = null;
  const attempts = Math.max(1, retries + 1);
  const startedAll = Date.now();

  try {
    for (let attempt = 1; attempt <= attempts; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const onExternalAbort = () => controller.abort();
      options.signal?.addEventListener('abort', onExternalAbort, { once: true });
      const started = Date.now();
      try {
        const response = await fetch(parsed, {
          method,
          headers: requestHeaders,
          body: payload as never,
          signal: controller.signal,
          // undici's fetch accepts a dispatcher at runtime; DOM typings do not expose it.
          ...({ dispatcher } as object),
        });
        const raw = await response.text();
        const truncated = raw.length > maxBytes;
        const text = truncated ? raw.slice(0, maxBytes) : raw;
        const responseHeaders: Record<string, string> = {};
        response.headers.forEach((value, key) => {
          responseHeaders[key.toLowerCase()] = value;
        });
        let parsedBody: unknown = text;
        const contentType = responseHeaders['content-type'] ?? '';
        if (text && (contentType.includes('json') || contentType.includes('+json'))) {
          try {
            parsedBody = JSON.parse(text);
          } catch {
            parsedBody = text;
          }
        }

        if (!response.ok) {
          const error = new HttpError(`${method} ${parsed.pathname} returned HTTP ${response.status}`, {
            status: response.status,
            code: response.status === 401 || response.status === 403 ? 'authentication_failed' : 'http_error',
            retryable: RETRYABLE_STATUS.has(response.status),
            bodySnippet: text.slice(0, 400),
          });
          if (error.retryable && attempt < attempts) {
            const retryAfter = parseRetryAfter(responseHeaders['retry-after']);
            lastError = error;
            await sleep(retryAfter ?? retryDelayMs * 2 ** (attempt - 1) + Math.random() * 150);
            continue;
          }
          throw error;
        }

        return {
          status: response.status,
          ok: true,
          headers: responseHeaders,
          body: parsedBody,
          text,
          durationMs: Date.now() - started,
          truncated,
        };
      } catch (err) {
        if (err instanceof HttpError) {
          if (err.retryable && attempt < attempts) {
            lastError = err;
            await sleep(retryDelayMs * 2 ** (attempt - 1) + Math.random() * 150);
            continue;
          }
          throw err;
        }
        const aborted = controller.signal.aborted;
        const code = aborted ? 'timeout' : 'network_error';
        const wrapped = new HttpError(
          aborted
            ? `${method} ${parsed.host} timed out after ${timeoutMs} ms`
            : `${method} ${parsed.host} failed: ${(err as Error).message}`,
          { code, retryable: !aborted },
        );
        if (attempt < attempts && !aborted) {
          lastError = wrapped;
          await sleep(retryDelayMs * 2 ** (attempt - 1) + Math.random() * 150);
          continue;
        }
        throw wrapped;
      } finally {
        clearTimeout(timer);
        options.signal?.removeEventListener('abort', onExternalAbort);
      }
    }
  } finally {
    await dispatcher.close().catch(() => undefined);
  }

  logger.warn({ url: parsed.host, durationMs: Date.now() - startedAll }, 'http request exhausted retries');
  throw lastError ?? new HttpError('Request failed', { code: 'network_error' });
}

export function basicAuthHeader(user: string, password: string): string {
  return `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;
}

export function bearerHeader(token: string): string {
  return `Bearer ${token}`;
}
