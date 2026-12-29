export class AppError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;
  readonly expose: boolean;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.details = details;
    this.expose = status < 500;
  }
}

export const errors = {
  badRequest: (message: string, details?: unknown) => new AppError(400, 'bad_request', message, details),
  unauthorized: (message = 'Authentication required') => new AppError(401, 'unauthorized', message),
  forbidden: (message = 'Insufficient permissions') => new AppError(403, 'forbidden', message),
  notFound: (message = 'Resource not found') => new AppError(404, 'not_found', message),
  conflict: (message: string, details?: unknown) => new AppError(409, 'conflict', message, details),
  unprocessable: (message: string, details?: unknown) => new AppError(422, 'unprocessable', message, details),
  tooMany: (message = 'Too many requests') => new AppError(429, 'rate_limited', message),
  internal: (message = 'Internal server error', details?: unknown) => new AppError(500, 'internal_error', message, details),
  notConfigured: (integration: string) =>
    new AppError(409, 'integration_not_configured', `${integration} is not configured`),
  unavailable: (integration: string, message: string) =>
    new AppError(502, 'integration_unavailable', `${integration}: ${message}`),
};

export interface SerializedError {
  error: {
    code: string;
    message: string;
    details?: unknown;
    requestId?: string;
  };
}

export function serializeError(err: unknown, requestId?: string): SerializedError {
  if (err instanceof AppError) {
    return {
      error: {
        code: err.code,
        message: err.expose ? err.message : 'Internal server error',
        ...(err.expose && err.details !== undefined ? { details: err.details } : {}),
        ...(requestId ? { requestId } : {}),
      },
    };
  }
  return {
    error: {
      code: 'internal_error',
      message: 'Internal server error',
      ...(requestId ? { requestId } : {}),
    },
  };
}
