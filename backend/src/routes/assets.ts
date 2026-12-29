import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, escapeRegex, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { Asset } from '../models/assets';
import { Finding } from '../models/findings';
import { assetSummary, refreshAssetInventory, syncWazuhAssets } from '../services/assetService';
import { recordAudit } from '../services/auditService';
import { params, query } from './helpers';

export const assetsRouter = Router();
assetsRouter.use(requireAuth);

const listSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).optional(),
  pageSize: z.coerce.number().int().min(1).max(200).optional(),
  status: z.string().max(40).optional(),
  criticality: z.string().max(40).optional(),
  environment: z.string().max(40).optional(),
  scanEnabled: z.enum(['true', 'false']).optional(),
  search: z.string().max(200).optional(),
});

assetsRouter.get(
  '/',
  requirePermission('assets:read'),
  validateQuery(listSchema),
  asyncHandler(async (req, res) => {
    const q = query<z.infer<typeof listSchema>>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 50;
    const filter: Record<string, unknown> = {};
    if (q.status) filter['agent.status'] = { $in: q.status.split(',') };
    if (q.criticality) filter.criticality = { $in: q.criticality.split(',') };
    if (q.environment) filter.environment = { $in: q.environment.split(',') };
    if (q.scanEnabled) filter.scanEnabled = q.scanEnabled === 'true';
    if (q.search) {
      const rx = new RegExp(escapeRegex(q.search), 'i');
      filter.$or = [{ hostname: rx }, { ip: rx }, { assetId: rx }, { 'os.name': rx }];
    }
    const [items, total] = await Promise.all([
      Asset.find(filter).sort({ criticality: 1, hostname: 1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      Asset.countDocuments(filter),
    ]);
    res.json(
      paginated(
        items.map((asset) => ({
          ...asset,
          _id: String(asset._id),
          openFindings: undefined,
        })),
        total,
        page,
        pageSize,
      ),
    );
  }),
);

assetsRouter.get(
  '/summary',
  requirePermission('assets:read'),
  asyncHandler(async (_req, res) => {
    const summary = await assetSummary();
    res.json(summary);
  }),
);

const idParams = z.object({ id: z.string().min(1).max(200) });

assetsRouter.get(
  '/:id',
  requirePermission('assets:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const id = params<{ id: string }>(req).id;
    const asset = await Asset.findOne({ $or: [{ assetId: id }, { hostname: id }] }).lean();
    if (!asset) throw errors.notFound('Asset not found');
    const findings = await Finding.find({ assetId: asset.assetId })
      .sort({ severity: 1, lastDetectedAt: -1 })
      .limit(200)
      .lean();
    res.json({
      ...asset,
      _id: String(asset._id),
      findings: findings.map((finding) => ({ ...finding, _id: String(finding._id) })),
      openFindings: findings.filter((finding) => ['open', 'reopened', 'acknowledged', 'remediation_pending'].includes(finding.status)).length,
    });
  }),
);

const syncSchema = z.object({
  refreshInventory: z.boolean().optional(),
});

assetsRouter.post(
  '/sync',
  requirePermission('assets:write'),
  writeLimiter,
  validateBody(syncSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof syncSchema>;
    const result = await syncWazuhAssets({
      userId: req.user?.id,
      email: req.user?.email,
      role: req.user?.role,
      refreshInventory: body.refreshInventory ?? false,
    });
    res.json(result);
  }),
);

assetsRouter.post(
  '/:id/refresh-inventory',
  requirePermission('assets:write'),
  writeLimiter,
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const result = await refreshAssetInventory(params<{ id: string }>(req).id);
    res.json(result);
  }),
);

const updateSchema = z.object({
  criticality: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  environment: z.enum(['production', 'staging', 'development', 'lab', 'unknown']).optional(),
  scanEnabled: z.boolean().optional(),
  notes: z.string().max(4000).optional(),
  tags: z.array(z.string().max(60)).max(30).optional(),
  displayName: z.string().max(200).optional(),
});

assetsRouter.patch(
  '/:id',
  requirePermission('assets:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(updateSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof updateSchema>;
    const id = params<{ id: string }>(req).id;
    const asset = await Asset.findOneAndUpdate(
      { $or: [{ assetId: id }, { hostname: id }] },
      { $set: body },
      { new: true },
    ).lean();
    if (!asset) throw errors.notFound('Asset not found');
    await recordAudit({
      action: 'assets.updated',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'asset', id: asset.assetId },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: body,
    });
    res.json({ assetId: asset.assetId, ...body });
  }),
);
