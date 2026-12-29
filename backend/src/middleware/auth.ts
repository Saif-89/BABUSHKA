import type { NextFunction, Request, Response } from 'express';
import { config } from '../config';
import { errors } from '../core/errors';
import { resolveSession } from '../services/authService';

function extractSessionToken(req: Request): string | undefined {
  const cookieToken = (req.cookies as Record<string, string> | undefined)?.[config.cookie.name];
  if (cookieToken) return cookieToken;
  const authorization = req.headers.authorization;
  if (typeof authorization === 'string' && authorization.startsWith('Bearer ')) {
    return authorization.slice(7).trim();
  }
  return undefined;
}

export async function requireAuth(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const token = extractSessionToken(req);
    if (!token) throw errors.unauthorized();
    const session = await resolveSession(token);
    if (!session) throw errors.unauthorized('Session expired or revoked');
    req.user = session.user;
    req.sessionId = session.sessionId;
    (req as Request & { sessionToken?: string }).sessionToken = token;
    next();
  } catch (err) {
    next(err);
  }
}

export async function optionalAuth(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const token = extractSessionToken(req);
    if (token) {
      const session = await resolveSession(token);
      if (session) {
        req.user = session.user;
        req.sessionId = session.sessionId;
      }
    }
  } catch {
    /* unauthenticated */
  }
  next();
}
