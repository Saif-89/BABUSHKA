import type { Request } from 'express';

/** Query and params are validated by middleware; these helpers keep handlers type-safe. */
export function query<T>(req: Request): T {
  return (req.validatedQuery ?? req.query) as T;
}

export function params<T>(req: Request): T {
  return (req.validatedParams ?? req.params) as T;
}

export function actorOf(req: Request): { userId: string; email: string; role: string } {
  if (!req.user) throw new Error('requireAuth must run before actorOf');
  return { userId: req.user.id, email: req.user.email, role: req.user.role };
}
