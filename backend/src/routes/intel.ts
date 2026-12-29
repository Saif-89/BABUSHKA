import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, escapeRegex, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { ThreatIndicator } from '../models/intel';
import { WorkflowExecution } from '../models/platform';
import {
  externalOtxLookup,
  intelStats,
  lookupObservables,
  recordIndicatorMatch,
  syncIntelSource,
} from '../services/intelService';
import { recordAudit } from '../services/auditService';
import type { Observable } from '../utils/network';
import { params, query } from './helpers';

export const intelRouter = Router();
intelRouter.use(requireAuth);

const observableSchema = z.object({
  type: z.enum(['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5', 'email', 'cve']),
  value: z.string().min(1).max(2048),
});

intelRouter.get(
  '/',
  requirePermission('intel:read'),
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(200).optional(),
      type: z.string().max(120).optional(),
      source: z.string().max(80).optional(),
      active: z.enum(['true', 'false', 'all']).optional(),
      minConfidence: z.coerce.number().min(0).max(100).optional(),
      search: z.string().max(200).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{
      page?: number;
      pageSize?: number;
      type?: string;
      source?: string;
      active?: string;
      minConfidence?: number;
      search?: string;
    }>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.type) filter.type = { $in: q.type.split(',') };
    if (q.source) filter['sources.source'] = q.source;
    if (q.active === 'true') filter.active = true;
    if (q.active === 'false') filter.active = false;
    if (q.minConfidence !== undefined) filter.confidence = { $gte: q.minConfidence };
    if (q.search) filter.value = new RegExp(escapeRegex(q.search), 'i');
    const [items, total] = await Promise.all([
      ThreatIndicator.find(filter).sort({ lastSeen: -1, confidence: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      ThreatIndicator.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

intelRouter.get(
  '/stats',
  requirePermission('intel:read'),
  asyncHandler(async (_req, res) => {
    res.json(await intelStats());
  }),
);

intelRouter.get(
  '/:indicatorId',
  requirePermission('intel:read'),
  validateParams(z.object({ indicatorId: z.string().min(1).max(200) })),
  asyncHandler(async (req, res) => {
    const indicator = await ThreatIndicator.findOne({ indicatorId: params<{ indicatorId: string }>(req).indicatorId }).lean();
    if (!indicator) throw errors.notFound('Indicator not found');
    res.json({ ...indicator, _id: String(indicator._id) });
  }),
);

const syncSchema = z.object({ maxPages: z.number().int().min(1).max(100).optional() });

intelRouter.post(
  '/sync/:source',
  requirePermission('intel:sync'),
  writeLimiter,
  validateParams(z.object({ source: z.enum(['otx', 'taxii']) })),
  validateBody(syncSchema),
  asyncHandler(async (req, res) => {
    const source = params<{ source: 'otx' | 'taxii' }>(req).source;
    const body = req.body as z.infer<typeof syncSchema>;
    const result = await syncIntelSource(source, {
      maxPages: body.maxPages,
      triggeredBy: { userId: req.user?.id, email: req.user?.email, role: req.user?.role },
    });
    res.json(result);
  }),
);

const lookupSchema = z.object({ observables: z.array(observableSchema).min(1).max(200) });

intelRouter.post(
  '/lookup',
  requirePermission('intel:read'),
  writeLimiter,
  validateBody(lookupSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof lookupSchema>;
    const matches = await lookupObservables(body.observables as Observable[]);
    await recordIndicatorMatch(matches.map((match) => match.indicatorId)).catch(() => undefined);
    res.json({ matches, matchCount: matches.length, checked: body.observables.length });
  }),
);

const externalCheckSchema = z.object({ observables: z.array(observableSchema).min(1).max(10) });

intelRouter.post(
  '/external-check',
  requirePermission('intel:read'),
  writeLimiter,
  validateBody(externalCheckSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof externalCheckSchema>;
    const result = await externalOtxLookup(body.observables as Observable[], 10);
    await recordAudit({
      action: 'intel.external_lookup',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      outcome: result.errors.length === 0 ? 'success' : 'failure',
      ip: req.ip,
      requestId: req.requestId,
      details: { checked: body.observables.length, errors: result.errors },
    });
    res.json(result);
  }),
);

intelRouter.patch(
  '/:indicatorId',
  requirePermission('intel:sync'),
  writeLimiter,
  validateParams(z.object({ indicatorId: z.string().min(1).max(200) })),
  validateBody(z.object({ active: z.boolean(), reason: z.string().max(1000).optional() })),
  asyncHandler(async (req, res) => {
    const body = req.body as { active: boolean; reason?: string };
    const indicatorId = params<{ indicatorId: string }>(req).indicatorId;
    const indicator = await ThreatIndicator.findOneAndUpdate(
      { indicatorId },
      { $set: { active: body.active } },
      { new: true },
    ).lean();
    if (!indicator) throw errors.notFound('Indicator not found');
    await recordAudit({
      action: 'intel.indicator_updated',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'threat_indicator', name: indicatorId },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: body,
    });
    res.json({ indicatorId, active: indicator.active });
  }),
);

intelRouter.get(
  '/sync/history',
  requirePermission('intel:read'),
  asyncHandler(async (_req, res) => {
    const executions = await WorkflowExecution.find({ workflowKey: /^intel-sync:/ })
      .sort({ createdAt: -1 })
      .limit(25)
      .lean();
    res.json({ items: executions.map((entry) => ({ ...entry, _id: String(entry._id) })) });
  }),
);
