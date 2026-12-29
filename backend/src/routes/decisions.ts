import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, escapeRegex, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { Decision } from '../models/decisions';
import { Alert, Incident } from '../models/alerts';
import { WorkflowExecution } from '../models/platform';
import {
  decideBlockForDecision,
  decisionStats,
  dismissDecision,
  executeBlockForDecision,
  generateDecisionReport,
  requestBlockForDecision,
  startInvestigation,
  verifyBlockForDecision,
} from '../services/decisionService';
import { recordAudit } from '../services/auditService';
import { actorOf, params, query } from './helpers';

export const decisionsRouter = Router();
decisionsRouter.use(requireAuth);

const listSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).optional(),
  pageSize: z.coerce.number().int().min(1).max(100).optional(),
  status: z.string().max(200).optional(),
  severity: z.string().max(80).optional(),
  search: z.string().max(200).optional(),
  test: z.enum(['true', 'false', 'all']).optional(),
});

decisionsRouter.get(
  '/',
  requirePermission('decisions:read'),
  validateQuery(listSchema),
  asyncHandler(async (req, res) => {
    const q = query<z.infer<typeof listSchema>>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.status) filter.status = { $in: q.status.split(',') };
    if (q.severity) filter.severity = { $in: q.severity.split(',') };
    if (q.test === 'true') filter.isTest = true;
    if (q.test === 'false') filter.isTest = { $ne: true };
    if (q.search) {
      const rx = new RegExp(escapeRegex(q.search), 'i');
      filter.$or = [{ title: rx }, { decisionId: rx }, { eventId: rx }, { srcIp: rx }, { targetHostname: rx }, { 'rule.description': rx }];
    }
    const [items, total] = await Promise.all([
      Decision.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      Decision.countDocuments(filter),
    ]);
    res.json(
      paginated(
        items.map((item) => ({
          ...item,
          _id: String(item._id),
          report: item.report?.markdown ? { title: item.report.title, version: item.report.version, generatedAt: item.report.generatedAt, length: item.report.markdown.length } : undefined,
        })),
        total,
        page,
        pageSize,
      ),
    );
  }),
);

decisionsRouter.get(
  '/summary',
  requirePermission('decisions:read'),
  asyncHandler(async (_req, res) => {
    res.json(await decisionStats());
  }),
);

const idParams = z.object({ decisionId: z.string().min(1).max(100) });

decisionsRouter.get(
  '/:decisionId',
  requirePermission('decisions:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const decisionId = params<{ decisionId: string }>(req).decisionId;
    const decision = await Decision.findOne({ decisionId }).lean();
    if (!decision) throw errors.notFound('Decision not found');
    const [alert, incident, execution] = await Promise.all([
      decision.alertId ? Alert.findById(decision.alertId).lean() : null,
      decision.incidentId ? Incident.findById(decision.incidentId).lean() : null,
      decision.workflowExecutionId ? WorkflowExecution.findOne({ executionId: decision.workflowExecutionId }).lean() : null,
    ]);
    const responseAction = (incident?.responseActions ?? []).find((entry) => entry.actionId === decision.responseActionId) ?? null;
    res.json({
      ...decision,
      _id: String(decision._id),
      alert: alert ? { ...alert, _id: String(alert._id) } : null,
      incident: incident ? { ...incident, _id: String(incident._id) } : null,
      responseAction,
      execution: execution ? { ...execution, _id: String(execution._id) } : null,
    });
  }),
);

decisionsRouter.post(
  '/:decisionId/investigate',
  requirePermission('decisions:write'),
  validateParams(idParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const actor = actorOf(req);
    const decision = await startInvestigation(params<{ decisionId: string }>(req).decisionId, actor);
    res.json(decision);
  }),
);

const blockRequestSchema = z.object({ durationSeconds: z.number().int().min(60).max(86400).optional() });

decisionsRouter.post(
  '/:decisionId/block/request',
  requirePermission('incidents:respond'),
  writeLimiter,
  validateParams(idParams),
  validateBody(blockRequestSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof blockRequestSchema>;
    const result = await requestBlockForDecision(params<{ decisionId: string }>(req).decisionId, actorOf(req), body);
    res.status(201).json(result);
  }),
);

const blockDecisionSchema = z.object({
  decision: z.enum(['approve', 'reject']),
  comment: z.string().max(1000).optional(),
});

decisionsRouter.post(
  '/:decisionId/block/decision',
  requirePermission('incidents:respond'),
  writeLimiter,
  validateParams(idParams),
  validateBody(blockDecisionSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof blockDecisionSchema>;
    const result = await decideBlockForDecision(params<{ decisionId: string }>(req).decisionId, body.decision, actorOf(req), body.comment);
    res.json(result);
  }),
);

decisionsRouter.post(
  '/:decisionId/block/execute',
  requirePermission('remediation:execute'),
  writeLimiter,
  validateParams(idParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const result = await executeBlockForDecision(params<{ decisionId: string }>(req).decisionId, actorOf(req));
    res.json(result);
  }),
);

decisionsRouter.post(
  '/:decisionId/block/verify',
  requirePermission('decisions:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const result = await verifyBlockForDecision(params<{ decisionId: string }>(req).decisionId, actorOf(req));
    res.json(result);
  }),
);

decisionsRouter.post(
  '/:decisionId/report',
  requirePermission('decisions:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const report = await generateDecisionReport(params<{ decisionId: string }>(req).decisionId, actorOf(req));
    res.status(201).json(report);
  }),
);

decisionsRouter.get(
  '/:decisionId/report',
  requirePermission('decisions:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const decision = await Decision.findOne({ decisionId: params<{ decisionId: string }>(req).decisionId }).lean();
    if (!decision) throw errors.notFound('Decision not found');
    if (!decision.report?.markdown) throw errors.notFound('No report has been generated for this decision yet');
    res.json({
      decisionId: decision.decisionId,
      title: decision.report.title,
      markdown: decision.report.markdown,
      version: decision.report.version,
      generatedAt: decision.report.generatedAt,
      generatedBy: decision.report.generatedBy,
    });
  }),
);

decisionsRouter.get(
  '/:decisionId/report.md',
  requirePermission('decisions:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const decision = await Decision.findOne({ decisionId: params<{ decisionId: string }>(req).decisionId }).lean();
    if (!decision) throw errors.notFound('Decision not found');
    if (!decision.report?.markdown) throw errors.notFound('No report has been generated for this decision yet');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${decision.decisionId}-report.md"`);
    res.send(decision.report.markdown);
  }),
);

decisionsRouter.post(
  '/:decisionId/dismiss',
  requirePermission('decisions:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(z.object({ reason: z.string().min(3).max(1000) })),
  asyncHandler(async (req, res) => {
    const body = req.body as { reason: string };
    const result = await dismissDecision(params<{ decisionId: string }>(req).decisionId, actorOf(req), body.reason);
    res.json(result);
  }),
);

/** Re-run the prevention-triage evaluation for an existing decision (re-checks alert enrichment). */
decisionsRouter.post(
  '/:decisionId/recheck',
  requirePermission('decisions:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const decision = await Decision.findOne({ decisionId: params<{ decisionId: string }>(req).decisionId });
    if (!decision) throw errors.notFound('Decision not found');
    const actor = actorOf(req);
    await Decision.updateOne(
      { _id: decision._id },
      { $push: { timeline: { at: new Date(), actor: actor.email, type: 'recheck_requested', message: 'Analyst requested a manual re-check of the triage state' } } },
    );
    await recordAudit({
      action: 'decisions.rechecked',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'decision', id: decision.decisionId },
      outcome: 'success',
    });
    res.json({ decisionId: decision.decisionId, status: decision.status, checks: decision.checks });
  }),
);
