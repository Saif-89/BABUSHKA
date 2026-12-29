import { rateLimit } from 'express-rate-limit';
import type { Request, Response, NextFunction } from 'express';
import { errors } from '../core/errors';

function limiter(options: { windowMs: number; limit: number; message: string }) {
  return rateLimit({
    windowMs: options.windowMs,
    limit: options.limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skip: (req: Request) => req.path === '/health' || req.path === '/ready',
    handler: (_req: Request, _res: Response, next: NextFunction) => {
      next(errors.tooMany(options.message));
    },
  });
}

export const globalLimiter = limiter({ windowMs: 60_000, limit: 600, message: 'Too many requests, slow down' });
export const authLimiter = limiter({ windowMs: 15 * 60_000, limit: 20, message: 'Too many authentication attempts' });
export const ingestLimiter = limiter({ windowMs: 60_000, limit: 240, message: 'Alert ingestion rate limit exceeded' });
export const aiLimiter = limiter({ windowMs: 60_000, limit: 20, message: 'AI analysis rate limit exceeded' });
export const remediationLimiter = limiter({ windowMs: 60_000, limit: 10, message: 'Remediation rate limit exceeded' });
export const writeLimiter = limiter({ windowMs: 60_000, limit: 120, message: 'Write rate limit exceeded' });
