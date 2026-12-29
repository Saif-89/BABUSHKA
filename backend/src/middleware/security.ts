import helmet from 'helmet';
import type { RequestHandler } from 'express';

/** API-only security headers. The frontend is served by nginx with its own CSP. */
export const securityHeaders: RequestHandler = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'none'"],
    },
  },
  crossOriginResourcePolicy: { policy: 'same-site' },
  referrerPolicy: { policy: 'no-referrer' },
  hsts: false,
  frameguard: { action: 'deny' },
});

/** Strip Mongo operator keys from untrusted objects before persistence. */
export function sanitizeOperators(value: unknown, depth = 0): unknown {
  if (depth > 12) return undefined;
  if (Array.isArray(value)) return value.map((item) => sanitizeOperators(item, depth + 1));
  if (value && typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (key.startsWith('$') || key.includes('\u0000')) continue;
      output[key] = sanitizeOperators(child, depth + 1);
    }
    return output;
  }
  return value;
}

export const mongoSanitizeBody: RequestHandler = (req, _res, next) => {
  if (req.body && typeof req.body === 'object') {
    req.body = sanitizeOperators(req.body);
  }
  next();
};
