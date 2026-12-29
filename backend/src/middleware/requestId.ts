import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export function requestIdMiddleware(req: Request, res: Response, next: NextFunction): void {
  const provided = req.headers['x-request-id'];
  const requestId =
    typeof provided === 'string' && /^[A-Za-z0-9_.:-]{8,128}$/.test(provided) ? provided : crypto.randomUUID();
  req.requestId = requestId;
  res.setHeader('x-request-id', requestId);
  next();
}
