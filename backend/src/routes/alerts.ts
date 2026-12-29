import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, clampInt, escapeRegex, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { Alert, Incident } from '../models/alerts';
import { Asset } from '../models/assets';
import {
  decideResponseAction,
  executeResponseAction,
  requestResponseAction,
  retryAlert,
  verifyResponseAction,
} from '../services/alertService';
import { recordAudit } from '../services/auditService';
import { actorOf, params, query } from './helpers';

export const alertsRouter = Router();
alertsRouter.use(requireAuth);

const listSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).optional(),
  pageSize: z.coerce.number().int().min(1).max(200).optional(),
  severity: z.string().max(40).optional(),
  status: z.string().max(40).optional(),
  source: z.string().max(40).optional(),
  eventType: z.string().max(60).optional(),
  assetId: z.string().max(200).optional(),
  search: z.string().max(200).optional(),
  from: z.string().max(40).optional(),
  to: z.string().max(40).optional(),
  test: z.enum(['true', 'false', 'all']).optional(),
});

alertsRouter.get(
  '/',
  requirePermission('alerts:read'),
  validateQuery(listSchema),
  asyncHandler(async (req, res) => {
    const q = query<z.infer<typeof listSchema>>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.severity) filter.severity = { $in: q.severity.split(',') };
    if (q.status) filter.status = { $in: q.status.split(',') };
    if (q.source) filter.source = q.source;
    if (q.eventType) filter.eventType = q.eventType;
    if (q.assetId) filter['asset.assetId'] = q.assetId;
    if (q.test === 'true') filter.isTest = true;
    if (q.test === 'false') filter.isTest = { $ne: true };
    if (q.from || q.to) {
      filter.timestamp = {
        ...(q.from ? { $gte: new Date(q.from) } : {}),
        ...(q.to ? { $lte: new Date(q.to) } : {}),
      };
    }
    if (q.search) {
      const rx = new RegExp(escapeRegex(q.search), 'i');
      filter.$or = [{ 'rule.description': rx }, { eventId: rx }, { 'asset.hostname': rx }, { 'asset.ip': rx }];
    }
    const [items, total] = await Promise.all([
      Alert.find(filter).sort({ timestamp: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      Alert.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

const idParams = z.object({ id: z.string().min(1).max(64) });

alertsRouter.get(
  '/:id',
  requirePermission('alerts:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const alert = await Alert.findById(params<{ id: string }>(req).id).lean();
    if (!alert) throw errors.notFound('Alert not found');
    let incident = null;
    if (alert.incidentId) {
      incident = await Incident.findById(alert.incidentId).select('title status severity responseActions').lean();
    }
    res.json({ ...alert, _id: String(alert._id), incident });
  }),
);

alertsRouter.post(
  '/:id/retry',
  requirePermission('alerts:retry'),
  writeLimiter,
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    await retryAlert(params<{ id: string }>(req).id);
    res.json({ retried: true });
  }),
);

// ---------------------------------------------------------------- incidents

export const incidentsRouter = Router();
incidentsRouter.use(requireAuth);

const incidentListSchema = listSchema.extend({
  responsePending: z.enum(['true', 'false']).optional(),
});

incidentsRouter.get(
  '/',
  requirePermission('incidents:read'),
  validateQuery(incidentListSchema),
  asyncHandler(async (req, res) => {
    const q = query<z.infer<typeof incidentListSchema>>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.severity) filter.severity = { $in: q.severity.split(',') };
    if (q.status) filter.status = { $in: q.status.split(',') };
    if (q.test === 'true') filter.isTest = true;
    if (q.test === 'false') filter.isTest = { $ne: true };
    if (q.search) {
      const rx = new RegExp(escapeRegex(q.search), 'i');
      filter.$or = [{ title: rx }, { description: rx }, { 'thehive.caseId': rx }];
    }
    if (q.responsePending === 'true') filter['responseActions.status'] = 'pending_approval';
    const [items, total] = await Promise.all([
      Incident.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      Incident.countDocuments(filter),
    ]);
    res.json(
      paginated(
        items.map((item) => ({
          ...item,
          _id: String(item._id),
          responseActions: item.responseActions ?? [],
          pendingActions: (item.responseActions ?? []).filter((action) => action.status === 'pending_approval').length,
        })),
        total,
        page,
        pageSize,
      ),
    );
  }),
);

incidentsRouter.get(
  '/:id',
  requirePermission('incidents:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const incident = await Incident.findById(params<{ id: string }>(req).id).lean();
    if (!incident) throw errors.notFound('Incident not found');
    const alerts = await Alert.find({ incidentId: incident._id }).sort({ timestamp: 1 }).lean();
    const assets = await Asset.find({ _id: { $in: incident.assets ?? [] } }).lean();
    res.json({
      ...incident,
      _id: String(incident._id),
      alerts: alerts.map((alert) => ({ ...alert, _id: String(alert._id) })),
      assetDetails: assets.map((asset) => ({ ...asset, _id: String(asset._id) })),
    });
  }),
);

const updateIncidentSchema = z.object({
  status: z.enum(['open', 'investigating', 'contained', 'resolved', 'closed']).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'informational']).optional(),
  assignedTo: z.string().max(64).nullable().optional(),
  comment: z.string().max(2000).optional(),
  tags: z.array(z.string().max(60)).max(20).optional(),
});

incidentsRouter.patch(
  '/:id',
  requirePermission('incidents:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(updateIncidentSchema),
  asyncHandler(async (req, res) => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const incident: any = await Incident.findById(params<{ id: string }>(req).id);
    if (!incident) throw errors.notFound('Incident not found');
    const body = req.body as z.infer<typeof updateIncidentSchema>;
    const actor = actorOf(req);
    if (body.status) {
      incident.status = body.status;
      if (['resolved', 'closed'].includes(body.status)) {
        incident.closedAt = new Date();
        incident.closedBy = actor.userId;
      }
    }
    if (body.severity) incident.severity = body.severity;
    if (body.assignedTo !== undefined) incident.assignedTo = body.assignedTo;
    if (body.tags) incident.tags = body.tags;
    incident.timeline = [
      ...(incident.timeline ?? []),
      {
        at: new Date(),
        actor: actor.email,
        type: 'incident_updated',
        message: body.comment ?? `Updated: ${Object.keys(body).filter((key) => key !== 'comment').join(', ') || 'comment'}`,
      },
    ];
    await incident.save();
    await recordAudit({
      action: 'incidents.updated',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'incident', id: String(incident._id) },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: body,
    });
    res.json({ id: String(incident._id), status: incident.status, severity: incident.severity });
  }),
);

const responseRequestSchema = z.object({
  type: z.enum(['wazuh_active_response', 'shuffle_webhook']),
  action: z.string().max(100).optional(),
  target: z.string().max(200).optional(),
  parameters: z.record(z.string(), z.unknown()).optional(),
});

incidentsRouter.post(
  '/:id/response-actions',
  requirePermission('incidents:respond'),
  writeLimiter,
  validateParams(idParams),
  validateBody(responseRequestSchema),
  asyncHandler(async (req, res) => {
    const action = await requestResponseAction(
      params<{ id: string }>(req).id,
      req.body as z.infer<typeof responseRequestSchema>,
      actorOf(req),
    );
    res.status(201).json({
      ...action,
      status: 'pending_approval',
      message: 'Response action recorded and awaiting independent approval. Nothing has been executed.',
    });
  }),
);

const decisionSchema = z.object({
  decision: z.enum(['approve', 'reject']),
  comment: z.string().max(1000).optional(),
});

incidentsRouter.post(
  '/:id/response-actions/:actionId/decision',
  requirePermission('incidents:respond'),
  writeLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64), actionId: z.string().min(1).max(64) })),
  validateBody(decisionSchema),
  asyncHandler(async (req, res) => {
    const p = params<{ id: string; actionId: string }>(req);
    const body = req.body as z.infer<typeof decisionSchema>;
    await decideResponseAction(p.id, p.actionId, body.decision, actorOf(req), body.comment);
    res.json({ actionId: p.actionId, decision: body.decision, executed: false });
  }),
);

incidentsRouter.post(
  '/:id/response-actions/:actionId/execute',
  requirePermission('remediation:execute'),
  writeLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64), actionId: z.string().min(1).max(64) })),
  asyncHandler(async (req, res) => {
    const p = params<{ id: string; actionId: string }>(req);
    const result = await executeResponseAction(p.id, p.actionId, actorOf(req));
    res.json({
      ...result,
      message:
        'The response action was submitted. Verification is still pending and the incident is not marked resolved from the execution result alone.',
    });
  }),
);

incidentsRouter.post(
  '/:id/response-actions/:actionId/verify',
  requirePermission('incidents:write'),
  writeLimiter,
  validateParams(z.object({ id: z.string().min(1).max(64), actionId: z.string().min(1).max(64) })),
  asyncHandler(async (req, res) => {
    const p = params<{ id: string; actionId: string }>(req);
    const result = await verifyResponseAction(p.id, p.actionId, actorOf(req));
    res.json(result);
  }),
);
