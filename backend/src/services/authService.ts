import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import { Session, User } from '../models/identity';
import { config } from '../config';
import { hashPassword, hashToken, randomToken, timingSafeEqualString, verifyPassword } from '../core/crypto';
import { errors } from '../core/errors';
import { recordAudit } from './auditService';

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

export function passwordPolicyIssues(password: string, email?: string, name?: string): string[] {
  const issues: string[] = [];
  if (password.length < 12) issues.push('Password must be at least 12 characters');
  if (!/[a-z]/.test(password)) issues.push('Password must include a lowercase letter');
  if (!/[A-Z]/.test(password)) issues.push('Password must include an uppercase letter');
  if (!/[0-9]/.test(password)) issues.push('Password must include a number');
  if (!/[^A-Za-z0-9]/.test(password)) issues.push('Password must include a symbol');
  if (email && password.toLowerCase().includes(email.split('@')[0]?.toLowerCase() ?? '')) {
    issues.push('Password must not contain the account name');
  }
  if (name && name.length > 2 && password.toLowerCase().includes(name.toLowerCase())) {
    issues.push('Password must not contain your name');
  }
  if (/^(password|changeme|admin|letmein|qwerty)/i.test(password)) issues.push('Password is too common');
  return issues;
}

export interface AuthenticatedUser {
  id: string;
  email: string;
  name: string;
  role: 'admin' | 'analyst' | 'operator' | 'viewer';
  mustChangePassword: boolean;
}

export async function authenticate(email: string, password: string, context: { ip?: string; userAgent?: string }): Promise<{
  user: AuthenticatedUser;
  token: string;
  csrfToken: string;
  expiresAt: Date;
}> {
  const normalizedEmail = email.trim().toLowerCase();
  const user = await User.findOne({ email: normalizedEmail }).select('+passwordHash');
  const genericFailure = errors.unauthorized('Invalid email or password');

  if (!user) {
    await recordAudit({
      action: 'auth.login',
      actor: { type: 'user', email: normalizedEmail },
      outcome: 'failure',
      ip: context.ip,
      userAgent: context.userAgent,
      details: { reason: 'unknown_account' },
    });
    throw genericFailure;
  }
  if (!user.active) {
    await recordAudit({
      action: 'auth.login',
      actor: { type: 'user', userId: String(user._id), email: user.email, role: user.role },
      outcome: 'denied',
      ip: context.ip,
      userAgent: context.userAgent,
      details: { reason: 'account_disabled' },
    });
    throw errors.forbidden('Account is disabled');
  }
  if (user.lockedUntil && user.lockedUntil > new Date()) {
    await recordAudit({
      action: 'auth.login',
      actor: { type: 'user', userId: String(user._id), email: user.email, role: user.role },
      outcome: 'denied',
      ip: context.ip,
      userAgent: context.userAgent,
      details: { reason: 'account_locked', lockedUntil: user.lockedUntil },
    });
    throw errors.tooMany('Account temporarily locked after repeated failed logins');
  }

  const valid = await verifyPassword(password, user.passwordHash ?? '');
  if (!valid) {
    const attempts = (user.failedLoginAttempts ?? 0) + 1;
    user.failedLoginAttempts = attempts;
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      user.lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000);
      user.failedLoginAttempts = 0;
    }
    await user.save();
    await recordAudit({
      action: 'auth.login',
      actor: { type: 'user', userId: String(user._id), email: user.email, role: user.role },
      outcome: 'failure',
      ip: context.ip,
      userAgent: context.userAgent,
      details: { reason: 'bad_password', attempts },
    });
    throw genericFailure;
  }

  user.failedLoginAttempts = 0;
  user.lockedUntil = undefined;
  user.lastLoginAt = new Date();
  await user.save();

  const token = randomToken(32);
  const csrfToken = randomToken(24);
  const expiresAt = new Date(Date.now() + config.cookie.sessionTtlHours * 60 * 60 * 1000);
  await Session.create({
    tokenHash: hashToken(token),
    userId: user._id,
    expiresAt,
    ip: context.ip,
    userAgent: context.userAgent?.slice(0, 400),
    lastSeenAt: new Date(),
  });

  await recordAudit({
    action: 'auth.login',
    actor: { type: 'user', userId: String(user._id), email: user.email, role: user.role },
    outcome: 'success',
    ip: context.ip,
    userAgent: context.userAgent,
    details: { sessionExpiresAt: expiresAt },
  });

  return {
    user: {
      id: String(user._id),
      email: user.email,
      name: user.name,
      role: user.role,
      mustChangePassword: user.mustChangePassword,
    },
    token,
    csrfToken,
    expiresAt,
  };
}

export async function resolveSession(token: string): Promise<{ user: AuthenticatedUser; sessionId: string } | null> {
  if (!token || token.length < 20) return null;
  const session = await Session.findOne({ tokenHash: hashToken(token), revokedAt: { $exists: false } }).lean();
  if (!session || session.expiresAt < new Date()) return null;
  const user = await User.findById(session.userId).lean();
  if (!user || !user.active) return null;
  // Touch at most once per five minutes to keep the write volume low.
  if (!session.lastSeenAt || Date.now() - new Date(session.lastSeenAt).getTime() > 5 * 60 * 1000) {
    await Session.updateOne({ _id: session._id }, { $set: { lastSeenAt: new Date() } });
  }
  return {
    user: {
      id: String(user._id),
      email: user.email,
      name: user.name,
      role: user.role,
      mustChangePassword: user.mustChangePassword,
    },
    sessionId: String(session._id),
  };
}

export async function revokeSession(token: string, actor?: { userId?: string; email?: string; role?: string }, context?: { ip?: string; userAgent?: string }): Promise<void> {
  const result = await Session.updateOne({ tokenHash: hashToken(token), revokedAt: { $exists: false } }, { $set: { revokedAt: new Date() } });
  if (result.modifiedCount > 0) {
    await recordAudit({
      action: 'auth.logout',
      actor: actor ? { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as AuthenticatedUser['role'] } : { type: 'system' },
      outcome: 'success',
      ip: context?.ip,
      userAgent: context?.userAgent,
    });
  }
}

export async function revokeAllSessionsForUser(userId: string, exceptSessionId?: string): Promise<void> {
  await Session.updateMany(
    { userId, revokedAt: { $exists: false }, ...(exceptSessionId ? { _id: { $ne: exceptSessionId } } : {}) },
    { $set: { revokedAt: new Date() } },
  );
}

export async function changePassword(
  userId: string,
  currentPassword: string,
  newPassword: string,
  context: { ip?: string; userAgent?: string; sessionId?: string },
): Promise<void> {
  const user = await User.findById(userId).select('+passwordHash');
  if (!user) throw errors.notFound('User not found');
  if (!(await verifyPassword(currentPassword, user.passwordHash ?? ''))) {
    throw errors.badRequest('Current password is incorrect');
  }
  const issues = passwordPolicyIssues(newPassword, user.email, user.name);
  if (issues.length > 0) throw errors.badRequest('Password does not meet policy', { issues });
  if (await verifyPassword(newPassword, user.passwordHash ?? '')) {
    throw errors.badRequest('New password must differ from the current password');
  }
  user.passwordHash = await hashPassword(newPassword);
  user.mustChangePassword = false;
  user.failedLoginAttempts = 0;
  user.lockedUntil = undefined;
  await user.save();
  await revokeAllSessionsForUser(String(user._id), context.sessionId);
  await recordAudit({
    action: 'auth.password_changed',
    actor: { type: 'user', userId: String(user._id), email: user.email, role: user.role },
    outcome: 'success',
    ip: context.ip,
    userAgent: context.userAgent,
  });
}

export function setSessionCookies(res: Response, token: string, csrfToken: string, expiresAt: Date): void {
  const secure = config.cookie.secure;
  const maxAge = expiresAt.getTime() - Date.now();
  res.cookie(config.cookie.name, token, {
    httpOnly: true,
    secure,
    sameSite: config.cookie.sameSite,
    path: '/',
    maxAge,
  });
  res.cookie(config.cookie.csrfName, csrfToken, {
    httpOnly: false,
    secure,
    sameSite: config.cookie.sameSite,
    path: '/',
    maxAge,
  });
}

export function clearSessionCookies(res: Response): void {
  res.clearCookie(config.cookie.name, { path: '/' });
  res.clearCookie(config.cookie.csrfName, { path: '/' });
}

/** Create the first administrator from environment configuration. */
export async function ensureBootstrapAdmin(): Promise<void> {
  const existing = await User.countDocuments({ role: 'admin', active: true });
  if (existing > 0) return;
  const { email, password, name } = config.bootstrapAdmin;
  if (!password) {
    // eslint-disable-next-line no-console
    console.warn('[babushka] No active administrator and BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD is unset; create one with the create-admin script.');
    return;
  }
  const issues = passwordPolicyIssues(password, email, name);
  if (issues.length > 0) {
    throw new Error(`Bootstrap admin password does not meet policy: ${issues.join('; ')}`);
  }
  const passwordHash = await hashPassword(password);
  try {
    await User.create({
      email,
      name,
      role: 'admin',
      passwordHash,
      active: true,
      mustChangePassword: true,
    });
    await recordAudit({
      action: 'users.bootstrap_admin_created',
      actor: { type: 'system', label: 'startup' },
      resource: { type: 'user', name: email },
      outcome: 'success',
      details: { mustChangePassword: true },
    });
    // eslint-disable-next-line no-console
    console.warn(`[babushka] Bootstrap administrator ${email} created. Change the password at first login.`);
  } catch (err) {
    if ((err as { code?: number }).code === 11000) return;
    throw err;
  }
}

export function constantTimeSecretMatch(provided: string | undefined, expected: string): boolean {
  if (!provided || !expected) return false;
  return timingSafeEqualString(provided, expected) || timingSafeEqualString(hashToken(provided), hashToken(expected));
}

export function requestIp(req: Request): string | undefined {
  return req.ip;
}

export function makeCsrfToken(): string {
  return crypto.randomBytes(24).toString('base64url');
}
