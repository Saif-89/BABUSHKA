import type { Role } from '../models/identity';

declare global {
  namespace Express {
    interface Request {
      user?: {
        id: string;
        email: string;
        name: string;
        role: Role;
      };
      sessionId?: string;
      requestId?: string;
      service?: string;
      validatedQuery?: unknown;
      validatedParams?: unknown;
    }
  }
}

export {};
