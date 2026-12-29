import type { NextFunction, Request, Response } from 'express';
import mongoose from 'mongoose';
import { ZodError } from 'zod';
import { AppError, serializeError } from '../core/errors';
import { logger } from '../core/logger';
import { HttpError } from '../integrations/http';
import { recordAudit } from '../services/auditService';

export function notFoundHandler(_req: Request, res: Response): void {
  res.status(404).json({ error: { code: 'not_found', message: 'Endpoint not found' } });
}

export function errorHandler(err: unknown, req: Request, res: Response, next: NextFunction): void {
  if (res.headersSent) {
    next(err);
    return;
  }

  if (err instanceof AppError) {
    if (err.status >= 500) logger.error({ err, requestId: req.requestId, path: req.originalUrl }, 'request failed');
    res.status(err.status).json(serializeError(err, req.requestId));
    return;
  }

  // Failures talking to Wazuh, Tracecat, Ollama, LDAP, etc. are upstream
  // availability problems, not bugs in Babushka. Map them to 503/504/502 so
  // callers can retry, without echoing internal connection details.
  if (err instanceof HttpError) {
    const status = err.code === 'timeout' ? 504 : err.code === 'network_error' ? 503 : 502;
    const code = status === 504 ? 'upstream_timeout' : status === 503 ? 'upstream_unavailable' : 'upstream_error';
    const message =
      status === 504
        ? 'Upstream service timed out'
        : status === 503
          ? 'Upstream service is unreachable'
          : 'Upstream service returned an error';
    logger.warn({ code: err.code, upstreamStatus: err.status, requestId: req.requestId, path: req.originalUrl }, message);
    res.status(status).json({ error: { code, message, requestId: req.requestId } });
    return;
  }

  if (err instanceof ZodError) {
    const details = err.issues.slice(0, 20).map((issue) => ({
      path: issue.path.map(String).join('.') || '(root)',
      message: issue.message,
    }));
    const wrapped = new AppError(400, 'bad_request', 'Validation failed', details);
    res.status(400).json(serializeError(wrapped, req.requestId));
    return;
  }

  const anyErr = err as { type?: string; status?: number; code?: number | string; message?: string; name?: string };
  if (anyErr.type === 'entity.too.large') {
    res.status(413).json(serializeError(new AppError(413, 'payload_too_large', 'Request payload too large'), req.requestId));
    return;
  }
  if (anyErr.type === 'entity.parse.failed') {
    res.status(400).json(serializeError(new AppError(400, 'invalid_json', 'Request body is not valid JSON'), req.requestId));
    return;
  }
  if (err instanceof mongoose.Error.ValidationError) {
    const details = Object.values(err.errors).map((entry) => ({ path: entry.path, message: entry.message }));
    res.status(400).json(serializeError(new AppError(400, 'validation_error', 'Database validation failed', details), req.requestId));
    return;
  }
  if (err instanceof mongoose.Error.CastError) {
    res.status(400).json(serializeError(new AppError(400, 'invalid_identifier', 'Invalid identifier'), req.requestId));
    return;
  }
  if (anyErr.code === 11000) {
    res.status(409).json(serializeError(new AppError(409, 'duplicate', 'Resource already exists'), req.requestId));
    return;
  }

  logger.error({ err, requestId: req.requestId, path: req.originalUrl, method: req.method }, 'unhandled error');
  void recordAudit({
    action: 'system.unhandled_error',
    actor: { type: 'system', label: 'api' },
    outcome: 'failure',
    ip: req.ip,
    requestId: req.requestId,
    resource: { type: 'endpoint', name: `${req.method} ${req.path}` },
    details: { message: (err as Error)?.message?.slice(0, 500) },
  });
  res.status(500).json(serializeError(new AppError(500, 'internal_error', 'Internal server error'), req.requestId));
}
