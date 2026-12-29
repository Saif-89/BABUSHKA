import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { aiLimiter } from '../middleware/rateLimit';
import { AiAnalysis } from '../models/ai';
import {
  aiAnalysisDetail,
  aiStatus,
  analysisOutputSchema,
  analyzeFinding,
  analyzeHuntingResult,
  generateRemediationDraft,
} from '../services/aiService';
import { params, query } from './helpers';

export const aiRouter = Router();
aiRouter.use(requireAuth);

aiRouter.get(
  '/status',
  requirePermission('ai:read'),
  asyncHandler(async (_req, res) => {
    res.json(await aiStatus());
  }),
);

aiRouter.get(
  '/analyses',
  requirePermission('ai:read'),
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(100).optional(),
      status: z.string().max(60).optional(),
      scope: z.string().max(120).optional(),
      refId: z.string().max(64).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{ page?: number; pageSize?: number; status?: string; scope?: string; refId?: string }>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.status) filter.status = { $in: q.status.split(',') };
    if (q.scope) filter.scope = { $in: q.scope.split(',') };
    if (q.refId) filter.refId = q.refId;
    const [items, total] = await Promise.all([
      AiAnalysis.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      AiAnalysis.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

aiRouter.get(
  '/analyses/:id',
  requirePermission('ai:read'),
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  asyncHandler(async (req, res) => {
    res.json(await aiAnalysisDetail(params<{ id: string }>(req).id));
  }),
);

aiRouter.post(
  '/findings/:id/analyze',
  requirePermission('ai:analyze'),
  aiLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64) })),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const result = await analyzeFinding(params<{ id: string }>(req).id, {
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

aiRouter.post(
  '/hunting-results/:id/analyze',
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

aiRouter.post(
  '/remediation-draft/:findingId',
  requirePermission('remediation:propose'),
  aiLimiter,
  validateParams(z.object({ findingId: z.string().min(1).max(64) })),
  validateBody(z.object({ analysisId: z.string().max(64).optional(), notes: z.string().max(2000).optional() })),
  asyncHandler(async (req, res) => {
    const body = req.body as { analysisId?: string; notes?: string };
    const result = await generateRemediationDraft(
      params<{ findingId: string }>(req).findingId,
      { userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      { analysisId: body.analysisId, operatorNotes: body.notes },
    );
    if (!result.draft) throw errors.unavailable('dolphin', 'No structured draft was produced');
    res.status(201).json({
      ...result,
      warning:
        'This is an AI draft only. It has not been validated or approved and must never be executed automatically.',
    });
  }),
);
