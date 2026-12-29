import type { NextFunction, Request, Response } from 'express';
import { config } from '../config';
import { errors } from '../core/errors';
import { hashToken, timingSafeEqualString } from '../core/crypto';
import { hasPermission, type Permission } from '../core/permissions';
import { recordAudit } from '../services/auditService';

export function requirePermission(permission: Permission) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      next(errors.unauthorized());
      return;
    }
    if (!hasPermission(req.user.role, permission)) {
      void recordAudit({
        action: 'authz.denied',
        actor: { type: 'user', userId: req.user.id, email: req.user.email, role: req.user.role },
        outcome: 'denied',
        ip: req.ip,
        requestId: req.requestId,
        details: { permission, method: req.method, path: req.originalUrl },
      });
      next(errors.forbidden(`Role ${req.user.role} lacks permission ${permission}`));
      return;
    }
    next();
  };
}

/** Double-submit CSRF token plus Origin validation for cookie-authenticated mutating requests. */
export function requireCsrf(req: Request, _res: Response, next: NextFunction): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    next();
    return;
  }
  // Bearer-token clients and service callers do not rely on ambient cookies.
  if (typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ')) {
    next();
    return;
  }
  if (typeof req.headers['x-service-token'] === 'string') {
    next();
    return;
  }
  const sessionCookie = (req.cookies as Record<string, string> | undefined)?.[config.cookie.name];
  if (!sessionCookie) {
    // No ambient session: authentication middleware will reject if required.
    next();
    return;
  }
  const origin = req.headers.origin;
  if (origin) {
    const allowed = new Set([config.publicOrigin, ...config.allowedOrigins].map((value) => value.replace(/\/$/, '')));
    try {
      const originUrl = new URL(origin);
      const requestHost = req.headers.host;
      const sameHost = requestHost && originUrl.host === requestHost;
      if (!allowed.has(originUrl.origin) && !sameHost) {
        next(errors.forbidden('Cross-origin request rejected'));
        return;
      }
    } catch {
      next(errors.forbidden('Invalid Origin header'));
      return;
    }
  }
  const cookieToken = (req.cookies as Record<string, string> | undefined)?.[config.cookie.csrfName];
  const headerToken = req.headers['x-babushka-csrf'];
  if (typeof headerToken !== 'string' || !cookieToken) {
    next(errors.forbidden('Missing CSRF token'));
    return;
  }
  const a = hashToken(headerToken);
  const b = hashToken(cookieToken);
  if (!timingSafeEqualString(a, b)) {
    next(errors.forbidden('Invalid CSRF token'));
    return;
  }
  next();
}

/** Service-to-service authentication for Tracecat orchestration callbacks. */
export function requireServiceToken(req: Request, _res: Response, next: NextFunction): void {
  if (!config.serviceToken) {
    next(errors.unavailable('orchestration', 'BABUSHKA_SERVICE_TOKEN is not configured'));
    return;
  }
  const provided = req.headers['x-service-token'];
  if (typeof provided !== 'string' || !timingSafeEqualString(hashToken(provided), hashToken(config.serviceToken))) {
    void recordAudit({
      action: 'authz.service_denied',
      actor: { type: 'service', label: 'unknown' },
      outcome: 'denied',
      ip: req.ip,
      requestId: req.requestId,
      details: { path: req.originalUrl },
    });
    next(errors.unauthorized('Invalid service token'));
    return;
  }
  req.service = 'tracecat';
  next();
}
