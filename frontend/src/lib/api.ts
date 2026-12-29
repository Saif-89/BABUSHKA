const BASE = '/api/v1';

export class ApiError extends Error {
  status: number;
  code?: string;
  details?: unknown;

  constructor(message: string, status: number, code?: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function readCookie(name: string): string | undefined {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : undefined;
}

type QueryValue = string | number | boolean | undefined | null;

function buildQuery(params?: Record<string, QueryValue>): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : '';
}

async function request<T>(
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE',
  path: string,
  options: { body?: unknown; params?: Record<string, QueryValue>; raw?: boolean } = {},
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  const init: RequestInit = { method, credentials: 'same-origin', headers };
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(options.body);
  }
  if (method !== 'GET') {
    const csrf = readCookie('babushka_csrf');
    if (csrf) headers['x-babushka-csrf'] = csrf;
  }
  let response: Response;
  try {
    response = await fetch(`${BASE}${path}${buildQuery(options.params)}`, init);
  } catch {
    throw new ApiError('Cannot reach the Babushka API. Check that the API container is running.', 0, 'network_error');
  }

  if (response.status === 204) return undefined as T;

  const contentType = response.headers.get('content-type') ?? '';
  const payload = contentType.includes('application/json') ? await response.json().catch(() => null) : await response.text();

  if (!response.ok) {
    if (response.status === 401 && !path.startsWith('/auth/login')) {
      window.dispatchEvent(new CustomEvent('babushka:unauthorized'));
    }
    const body = (payload ?? {}) as { message?: string; error?: { message?: string; code?: string; details?: unknown }; details?: unknown };
    const message =
      body.message ?? body.error?.message ?? (typeof payload === 'string' && payload ? payload.slice(0, 300) : `Request failed (${response.status})`);
    throw new ApiError(message, response.status, body.error?.code, body.details ?? body.error?.details);
  }

  return normalizePayload(payload) as T;
}

/**
 * The API returns paginated collections as
 * `{ items, pagination: { page, pageSize, total, pages } }`.
 * Flatten the pagination block so pages can read `total`/`page`/`pageSize`
 * directly, while leaving every other response untouched.
 */
function normalizePayload(payload: unknown): unknown {
  if (
    payload &&
    typeof payload === 'object' &&
    Array.isArray((payload as { items?: unknown }).items) &&
    (payload as { pagination?: unknown }).pagination &&
    typeof (payload as { pagination: { total?: unknown } }).pagination === 'object'
  ) {
    const { pagination, ...rest } = payload as { pagination: Record<string, unknown> };
    return { ...rest, ...pagination };
  }
  return payload;
}


export const api = {
  get: <T>(path: string, params?: Record<string, QueryValue>) => request<T>('GET', path, { params }),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, { body: body ?? {} }),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, { body: body ?? {} }),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, { body: body ?? {} }),
  del: <T>(path: string) => request<T>('DELETE', path),
};

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return 'Unexpected error';
}
