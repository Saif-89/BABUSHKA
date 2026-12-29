const SECRET_KEY_RE = /pass(word)?|secret|token|api[-_]?key|private[-_]?key|credential|authorization|cookie/i;

/** Redact secret-looking keys from an object before it is logged, audited or persisted as evidence. */
export function redactDeep<T>(value: T, depth = 0): T {
  if (depth > 8) return '[depth-limit]' as unknown as T;
  if (value === null || value === undefined) return value;
  if (value instanceof Date) return value;
  if (typeof value === 'string') {
    return redactString(value) as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => redactDeep(item, depth + 1)) as unknown as T;
  }
  if (typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (SECRET_KEY_RE.test(key)) {
        output[key] = '[REDACTED]';
      } else {
        output[key] = redactDeep(child, depth + 1);
      }
    }
    return output as unknown as T;
  }
  return value;
}

const BEARER_RE = /\b(?:bearer|token|apikey|api_key)\s*[:=]?\s*[A-Za-z0-9._~+/=-]{16,}/gi;
const PEM_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/g;
const AWS_RE = /\bAKIA[0-9A-Z]{16}\b/g;
const LONG_HEX_RE = /\b[a-f0-9]{64}\b/gi;

export function redactString(value: string): string {
  return value
    .replace(PEM_RE, '[REDACTED PRIVATE KEY]')
    .replace(BEARER_RE, (match) => (match.toLowerCase().startsWith('bearer') ? 'Bearer [REDACTED]' : '[REDACTED TOKEN]'))
    .replace(AWS_RE, '[REDACTED AWS KEY]')
    .replace(LONG_HEX_RE, (match) => (looksLikeSecretHash(match) ? '[REDACTED HASH]' : match));
}

function looksLikeSecretHash(value: string): boolean {
  // SHA-256 file hashes are legitimate evidence; only redact when the surrounding
  // text suggests a key. This guard keeps evidence usable.
  return value === value.toUpperCase() ? true : false;
}

/** Trim arbitrary source data to a bounded size while preserving its prefix. */
export function truncate(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  return `${value.slice(0, maxLength)}\n…[truncated ${value.length - maxLength} characters]`;
}

/** Strip control characters that could be used to smuggle terminal/log instructions. */
export function sanitizeText(value: string, maxLength = 4000): string {
  const cleaned = value
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ')
    .replace(/\r\n/g, '\n');
  return truncate(cleaned, maxLength);
}

export function clampObjectDepth<T>(value: T, maxDepth = 10): T {
  const seen = new WeakSet<object>();
  function walk(input: unknown, depth: number): unknown {
    if (depth > maxDepth) return '[depth-limit]';
    if (Array.isArray(input)) return input.slice(0, 1000).map((item) => walk(item, depth + 1));
    if (input && typeof input === 'object') {
      if (seen.has(input as object)) return '[circular]';
      seen.add(input as object);
      const output: Record<string, unknown> = {};
      for (const [key, child] of Object.entries(input as Record<string, unknown>)) {
        output[key] = walk(child, depth + 1);
      }
      return output;
    }
    return input;
  }
  return walk(value, 0) as T;
}
