import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { aiLimiter, writeLimiter } from '../middleware/rateLimit';
import { HuntingCampaign, HuntingResult } from '../models/hunting';
import { analysisOutputSchema, analyzeHuntingResult } from '../services/aiService';
import { huntingStats, huntScenarios, planHuntFromIntent, scenarioCatalog, startHunt, triageHuntingResult } from '../services/huntingService';
import { params, query } from './helpers';

export const huntingRouter = Router();
huntingRouter.use(requireAuth);

huntingRouter.get(
  '/scenarios',
  requirePermission('hunting:read'),
  asyncHandler(async (_req, res) => {
    res.json({ scenarios: scenarioCatalog(), count: huntScenarios.length });
  }),
);

huntingRouter.get(
  '/stats',
  requirePermission('hunting:read'),
  asyncHandler(async (_req, res) => {
    res.json(await huntingStats());
  }),
);

huntingRouter.get(
  '/campaigns',
  requirePermission('hunting:read'),
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(100).optional(),
      status: z.string().max(40).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{ page?: number; pageSize?: number; status?: string }>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 20;
    const filter: Record<string, unknown> = {};
    if (q.status) filter.status = q.status;
    const [items, total] = await Promise.all([
      HuntingCampaign.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      HuntingCampaign.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

huntingRouter.get(
  '/campaigns/:id',
  requirePermission('hunting:read'),
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  asyncHandler(async (req, res) => {
    const campaign = await HuntingCampaign.findById(params<{ id: string }>(req).id).lean();
    if (!campaign) throw errors.notFound('Hunt campaign not found');
    const results = await HuntingResult.find({ campaignId: campaign._id }).sort({ severity: 1, createdAt: -1 }).lean();
    res.json({
      ...campaign,
      _id: String(campaign._id),
      results: results.map((result) => ({ ...result, _id: String(result._id) })),
    });
  }),
);

huntingRouter.get(
  '/results',
  requirePermission('hunting:read'),
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(200).optional(),
      status: z.string().max(60).optional(),
      classification: z.string().max(120).optional(),
      severity: z.string().max(80).optional(),
      campaignId: z.string().max(64).optional(),
      scenarioId: z.string().max(120).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{
      page?: number;
      pageSize?: number;
      status?: string;
      classification?: string;
      severity?: string;
      campaignId?: string;
      scenarioId?: string;
    }>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.status) filter.status = { $in: q.status.split(',') };
    if (q.classification) filter.classification = { $in: q.classification.split(',') };
    if (q.severity) filter.severity = { $in: q.severity.split(',') };
    if (q.campaignId) filter.campaignId = q.campaignId;
    if (q.scenarioId) filter.scenarioId = q.scenarioId;
    const [items, total] = await Promise.all([
      HuntingResult.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      HuntingResult.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

huntingRouter.get(
  '/results/:id',
  requirePermission('hunting:read'),
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  asyncHandler(async (req, res) => {
    const result = await HuntingResult.findById(params<{ id: string }>(req).id).lean();
    if (!result) throw errors.notFound('Hunting result not found');
    const campaign = await HuntingCampaign.findById(result.campaignId).lean();
    const { AiAnalysis } = await import('../models/ai.js');
    const analysis = result.aiAnalysisId ? await AiAnalysis.findById(result.aiAnalysisId).lean() : null;
    res.json({ ...result, _id: String(result._id), campaign, aiAnalysis: analysis });
  }),
);

const runSchema = z.object({
  scenarios: z.array(z.string().max(120)).max(20).optional(),
  hours: z.number().int().min(1).max(720).optional(),
});

huntingRouter.post(
  '/plan',
  requirePermission('hunting:run'),
  requirePermission('ai:analyze'),
  aiLimiter,
  validateBody(z.object({ intent: z.string().trim().min(8).max(2000), hours: z.number().int().min(1).max(720) })),
  asyncHandler(async (req, res) => {
    const body = req.body as { intent: string; hours: number };
    const plan = await planHuntFromIntent(body.intent, body.hours, {
      userId: req.user?.id,
      email: req.user?.email,
      role: req.user?.role,
    });
    res.json({
      ...plan,
      requiresConfirmation: true,
      dataSource: 'Wazuh alert history',
      message: 'Review the selected scenarios, then explicitly start the hunt.',
    });
  }),
);

huntingRouter.post(
  '/run',
  requirePermission('hunting:run'),
  writeLimiter,
  validateBody(runSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof runSchema>;
    const result = await startHunt({
      scenarios: body.scenarios,
      hours: body.hours,
      trigger: 'manual',
      actor: { userId: req.user?.id, email: req.user?.email, role: req.user?.role },
    });
    res.status(202).json({ ...result, message: 'Hunt started. Results will appear as scenarios complete.' });
  }),
);

const triageSchema = z.object({
  status: z.enum(['triaged', 'dismissed', 'escalated', 'confirmed']),
  comment: z.string().max(2000).optional(),
});

huntingRouter.post(
  '/results/:id/triage',
  requirePermission('hunting:triage'),
  writeLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  validateBody(triageSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof triageSchema>;
    const result = await triageHuntingResult(params<{ id: string }>(req).id, body, {
      userId: req.user?.id ?? '',
      email: req.user?.email ?? '',
      role: req.user?.role ?? '',
    });
    res.json(result);
  }),
);

huntingRouter.post(
  '/results/:id/analyze',
  requirePermission('ai:analyze'),
  aiLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const result = await analyzeHuntingResult(params<{ id: string }>(req).id, {
      userId: req.user?.id,
      email: req.user?.email,
      role: req.user?.role,
    });
    const parsed = analysisOutputSchema.safeParse(result.output);
    res.status(201).json({
      ...result,
      output: parsed.success ? result.output : null,
      warning: parsed.success ? undefined : 'Model output failed schema validation and was stored for review only.',
    });
  }),
);
