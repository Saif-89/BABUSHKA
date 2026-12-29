import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, paginated } from '../core/http';
import { errors } from '../core/errors';
import { config, redactedConfigSummary } from '../config';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateQuery } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { AuditLog, Setting, WorkflowExecution } from '../models/platform';
import { dashboardSummary, platformHealth } from '../services/healthService';
import { recordAudit, verifyAuditChain } from '../services/auditService';
import { runJobNow, schedulerState } from '../services/schedulerService';
import { workerStats } from '../services/workerService';
import { query } from './helpers';

// ---------------------------------------------------------------- dashboard

export const dashboardRouter = Router();
dashboardRouter.use(requireAuth);

dashboardRouter.get(
  '/',
  asyncHandler(async (_req, res) => {
    const [summary, health] = await Promise.all([dashboardSummary(), platformHealth()]);
    res.json({
      ...summary,
      integrations: health.integrations,
      integrationSummary: health.integrationSummary,
      scheduler: health.scheduler,
      worker: workerStats(),
      health: { status: health.status, uptimeSeconds: health.uptimeSeconds },
    });
  }),
);

// ------------------------------------------------------------------- audit

export const auditRouter = Router();
auditRouter.use(requireAuth, requirePermission('audit:read'));

auditRouter.get(
  '/',
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(200).optional(),
      action: z.string().max(120).optional(),
      outcome: z.enum(['success', 'failure', 'denied']).optional(),
      actor: z.string().max(320).optional(),
      from: z.string().max(40).optional(),
      to: z.string().max(40).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{
      page?: number;
      pageSize?: number;
      action?: string;
      outcome?: string;
      actor?: string;
      from?: string;
      to?: string;
    }>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 50;
    const filter: Record<string, unknown> = {};
    if (q.action) filter.action = new RegExp(`^${q.action.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i');
    if (q.outcome) filter.outcome = q.outcome;
    if (q.actor) filter.$or = [{ 'actor.email': q.actor.toLowerCase() }, { 'actor.label': q.actor }];
    if (q.from || q.to) {
      filter.at = {
        ...(q.from ? { $gte: new Date(q.from) } : {}),
        ...(q.to ? { $lte: new Date(q.to) } : {}),
      };
    }
    const [items, total, integrity] = await Promise.all([
      AuditLog.find(filter).sort({ seq: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      AuditLog.countDocuments(filter),
      verifyAuditChain(),
    ]);
    res.json({
      ...paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize),
      integrity: { chainEnabled: config.auditHashChain, ...integrity },
    });
  }),
);

auditRouter.get(
  '/verify',
  asyncHandler(async (_req, res) => {
    res.json({ chainEnabled: config.auditHashChain, ...(await verifyAuditChain()) });
  }),
);

// --------------------------------------------------------------- workflows

export const workflowsRouter = Router();
workflowsRouter.use(requireAuth);

workflowsRouter.get(
  '/',
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(100).optional(),
      provider: z.string().max(40).optional(),
      status: z.string().max(80).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{ page?: number; pageSize?: number; provider?: string; status?: string }>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.provider) filter.provider = q.provider;
    if (q.status) filter.status = { $in: q.status.split(',') };
    const [items, total] = await Promise.all([
      WorkflowExecution.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      WorkflowExecution.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

// ---------------------------------------------------------------- settings

export const settingsRouter = Router();
settingsRouter.use(requireAuth);

const EDITABLE_SETTING_KEYS = [
  'ai.autoAnalyze',
  'ui.banner',
  'ui.maintenanceNotice',
  'hunting.defaultHours',
  'assessment.defaultSources',
] as const;

const settingSchema = z.object({
  key: z.enum(EDITABLE_SETTING_KEYS),
  value: z.unknown(),
});

settingsRouter.get(
  '/',
  requirePermission('settings:read'),
  asyncHandler(async (_req, res) => {
    const stored = await Setting.find({ key: { $in: EDITABLE_SETTING_KEYS } }).lean();
    res.json({
      effective: redactedConfigSummary(),
      scheduler: schedulerState(),
      worker: workerStats(),
      editable: EDITABLE_SETTING_KEYS,
      stored: stored.map((entry) => ({ key: entry.key, value: entry.value, updatedAt: entry.updatedAt })),
      security: {
        sessionTtlHours: config.cookie.sessionTtlHours,
        cookieSecure: config.cookie.secure,
        ingestSignatureRequired: config.ingest.requireSignature,
        remediationEnabled: config.remediation.enabled,
        allowUnvalidatedScripts: config.remediation.allowUnvalidatedScripts,
        requireHostKeyVerification: config.remediation.requireHostKeyVerification,
        serviceTokenConfigured: Boolean(config.serviceToken),
      },
    });
  }),
);

settingsRouter.put(
  '/',
  requirePermission('settings:write'),
  writeLimiter,
  validateBody(settingSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof settingSchema>;
    if (typeof body.value === 'string' && body.value.length > 10000) throw errors.badRequest('Setting value is too long');
    await Setting.updateOne(
      { key: body.key },
      { $set: { value: body.value, updatedBy: req.user?.id } },
      { upsert: true },
    );
    await recordAudit({
      action: 'settings.updated',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'setting', name: body.key },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: { key: body.key, value: body.value },
    });
    res.json({ key: body.key, value: body.value });
  }),
);

// ------------------------------------------------------------- operations

export const operationsRouter = Router();
operationsRouter.use(requireAuth, requirePermission('settings:write'));

operationsRouter.get(
  '/status',
  asyncHandler(async (_req, res) => {
    res.json({ scheduler: schedulerState(), worker: workerStats(), config: redactedConfigSummary() });
  }),
);

operationsRouter.post(
  '/jobs/:name/run',
  writeLimiter,
  asyncHandler(async (req, res) => {
    const name = String(req.params.name ?? '');
    if (!['assessment', 'hunting', 'intel-sync', 'integration-health', 'retention'].includes(name)) {
      throw errors.notFound('Unknown job');
    }
    const summary = await runJobNow(name as never);
    res.json({ job: name, summary });
  }),
);
