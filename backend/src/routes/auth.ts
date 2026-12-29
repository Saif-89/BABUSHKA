import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler } from '../core/http';
import { errors } from '../core/errors';
import { permissionsFor } from '../core/permissions';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams } from '../middleware/validate';
import { authLimiter, writeLimiter } from '../middleware/rateLimit';
import {
  authenticate,
  changePassword,
  clearSessionCookies,
  setSessionCookies,
} from '../services/authService';
import { recordAudit } from '../services/auditService';
import { params } from './helpers';

export const authRouter = Router();

const loginSchema = z.object({
  email: z.string().email().max(320),
  password: z.string().min(1).max(1024),
});

authRouter.post(
  '/login',
  authLimiter,
  validateBody(loginSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof loginSchema>;
    const result = await authenticate(body.email, body.password, {
      ip: req.ip,
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    });
    setSessionCookies(res, result.token, result.csrfToken, result.expiresAt);
    res.status(200).json({
      user: result.user,
      permissions: permissionsFor(result.user.role),
      expiresAt: result.expiresAt,
    });
  }),
);

authRouter.post(
  '/logout',
  asyncHandler(async (req, res) => {
    const token = (req.cookies as Record<string, string> | undefined)?.babushka_session;
    if (token) {
      const { revokeSession } = await import('../services/authService.js');
      await revokeSession(
        token,
        req.user ? { userId: req.user.id, email: req.user.email, role: req.user.role } : undefined,
        { ip: req.ip },
      );
    }
    clearSessionCookies(res);
    res.status(204).send();
  }),
);

authRouter.get(
  '/me',
  requireAuth,
  asyncHandler(async (req, res) => {
    if (!req.user) throw errors.unauthorized();
    res.json({
      user: req.user,
      permissions: permissionsFor(req.user.role),
      sessionId: req.sessionId,
    });
  }),
);

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(1024),
  newPassword: z.string().min(12).max(1024),
});

authRouter.post(
  '/change-password',
  requireAuth,
  writeLimiter,
  validateBody(changePasswordSchema),
  asyncHandler(async (req, res) => {
    if (!req.user) throw errors.unauthorized();
    const body = req.body as z.infer<typeof changePasswordSchema>;
    await changePassword(req.user.id, body.currentPassword, body.newPassword, {
      ip: req.ip,
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
      sessionId: req.sessionId,
    });
    clearSessionCookies(res);
    res.json({ changed: true, message: 'Password changed. All other sessions were revoked; sign in again.' });
  }),
);

// ------------------------------------------------------------------ users

export const usersRouter = Router();

usersRouter.use(requireAuth, requirePermission('users:manage'));

usersRouter.get(
  '/',
  asyncHandler(async (_req, res) => {
    const { User } = await import('../models/identity.js');
    const users = await User.find({}).sort({ createdAt: 1 }).lean();
    res.json({
      items: users.map((user) => ({
        id: String(user._id),
        email: user.email,
        name: user.name,
        role: user.role,
        active: user.active,
        mustChangePassword: user.mustChangePassword,
        lastLoginAt: user.lastLoginAt,
        lockedUntil: user.lockedUntil,
        createdAt: user.createdAt,
      })),
    });
  }),
);

const createUserSchema = z.object({
  email: z.string().email().max(320),
  name: z.string().min(1).max(120),
  role: z.enum(['admin', 'analyst', 'operator', 'viewer']),
  password: z.string().min(12).max(1024),
});

usersRouter.post(
  '/',
  writeLimiter,
  validateBody(createUserSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof createUserSchema>;
    const { User } = await import('../models/identity.js');
    const { hashPassword } = await import('../core/crypto.js');
    const { passwordPolicyIssues } = await import('../services/authService.js');
    const issues = passwordPolicyIssues(body.password, body.email, body.name);
    if (issues.length > 0) throw errors.badRequest('Password does not meet policy', { issues });
    const passwordHash = await hashPassword(body.password);
    const user = await User.create({
      email: body.email.toLowerCase(),
      name: body.name,
      role: body.role,
      passwordHash,
      active: true,
      mustChangePassword: true,
      createdBy: req.user?.id,
    });
    await recordAudit({
      action: 'users.created',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'user', id: String(user._id), name: user.email },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: { role: user.role },
    });
    res.status(201).json({ id: String(user._id), email: user.email, role: user.role });
  }),
);

const updateUserSchema = z.object({
  name: z.string().min(1).max(120).optional(),
  role: z.enum(['admin', 'analyst', 'operator', 'viewer']).optional(),
  active: z.boolean().optional(),
  resetPassword: z.string().min(12).max(1024).optional(),
  unlock: z.boolean().optional(),
});

usersRouter.patch(
  '/:id',
  writeLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  validateBody(updateUserSchema),
  asyncHandler(async (req, res) => {
    const { User } = await import('../models/identity.js');
    const body = req.body as z.infer<typeof updateUserSchema>;
    const user = await User.findById(params<{ id: string }>(req).id);
    if (!user) throw errors.notFound('User not found');
    if (body.name) user.name = body.name;
    if (body.role) user.role = body.role;
    if (typeof body.active === 'boolean') user.active = body.active;
    if (body.unlock) {
      user.lockedUntil = undefined;
      user.failedLoginAttempts = 0;
    }
    if (body.resetPassword) {
      const { hashPassword } = await import('../core/crypto.js');
      const { passwordPolicyIssues, revokeAllSessionsForUser } = await import('../services/authService.js');
      const issues = passwordPolicyIssues(body.resetPassword, user.email, user.name);
      if (issues.length > 0) throw errors.badRequest('Password does not meet policy', { issues });
      user.passwordHash = await hashPassword(body.resetPassword);
      user.mustChangePassword = true;
      await revokeAllSessionsForUser(String(user._id));
    }
    await user.save();
    await recordAudit({
      action: 'users.updated',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'user', id: String(user._id), name: user.email },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: {
        role: body.role,
        active: body.active,
        passwordReset: Boolean(body.resetPassword),
        unlocked: Boolean(body.unlock),
      },
    });
    res.json({ id: String(user._id), role: user.role, active: user.active });
  }),
);
