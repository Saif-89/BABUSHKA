import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, escapeRegex, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { aiLimiter, writeLimiter } from '../middleware/rateLimit';
import { Assessment, Finding } from '../models/findings';
import { analysisOutputSchema, analyzeFinding } from '../services/aiService';
import { assessmentSources, startAssessment } from '../services/assessmentService';
import { recordAudit } from '../services/auditService';
import { params, query } from './helpers';

export const findingsRouter = Router();
findingsRouter.use(requireAuth);

const listSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).optional(),
  pageSize: z.coerce.number().int().min(1).max(200).optional(),
  severity: z.string().max(60).optional(),
  status: z.string().max(120).optional(),
  source: z.string().max(120).optional(),
  category: z.string().max(200).optional(),
  assetId: z.string().max(200).optional(),
  cve: z.string().max(40).optional(),
  search: z.string().max(200).optional(),
  test: z.enum(['true', 'false']).optional(),
});

findingsRouter.get(
  '/',
  requirePermission('findings:read'),
  validateQuery(listSchema),
  asyncHandler(async (req, res) => {
    const q = query<z.infer<typeof listSchema>>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const filter: Record<string, unknown> = {};
    if (q.severity) filter.severity = { $in: q.severity.split(',') };
    if (q.status) filter.status = { $in: q.status.split(',') };
    if (q.source) filter.source = { $in: q.source.split(',') };
    if (q.category) filter.category = { $in: q.category.split(',') };
    if (q.assetId) filter.assetId = q.assetId;
    if (q.cve) filter.cve = q.cve.toUpperCase();
    if (q.test === 'true') filter.isTest = true;
    if (q.search) {
      const rx = new RegExp(escapeRegex(q.search), 'i');
      filter.$or = [{ title: rx }, { description: rx }, { cve: rx }, { controlRef: rx }, { assetHostname: rx }];
    }
    const [items, total] = await Promise.all([
      Finding.find(filter).sort({ severity: 1, lastDetectedAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      Finding.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

findingsRouter.get(
  '/summary',
  requirePermission('findings:read'),
  asyncHandler(async (_req, res) => {
    const [bySeverity, byStatus, bySource, byCategory, total] = await Promise.all([
      Finding.aggregate([{ $group: { _id: '$severity', count: { $sum: 1 } } }]),
      Finding.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]),
      Finding.aggregate([{ $group: { _id: '$source', count: { $sum: 1 } } }]),
      Finding.aggregate([{ $group: { _id: '$category', count: { $sum: 1 } } }]),
      Finding.countDocuments({}),
    ]);
    const map = (rows: Array<{ _id: unknown; count: number }>, key: string) =>
      rows.map((row) => ({ [key]: row._id ?? 'unknown', count: row.count }));
    res.json({
      total,
      bySeverity: map(bySeverity, 'severity'),
      byStatus: map(byStatus, 'status'),
      bySource: map(bySource, 'source'),
      byCategory: map(byCategory, 'category'),
    });
  }),
);

const idParams = z.object({ id: z.string().min(1).max(64) });

findingsRouter.get(
  '/:id',
  requirePermission('findings:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const finding = await Finding.findById(params<{ id: string }>(req).id).lean();
    if (!finding) throw errors.notFound('Finding not found');
    const { AiAnalysis } = await import('../models/ai.js');
    const { RemediationProposal } = await import('../models/remediation.js');
    const [analysis, proposals] = await Promise.all([
      finding.aiAnalysisId ? AiAnalysis.findById(finding.aiAnalysisId).lean() : null,
      RemediationProposal.find({ findingId: finding._id }).sort({ createdAt: -1 }).lean(),
    ]);
    res.json({
      ...finding,
      _id: String(finding._id),
      aiAnalysis: analysis,
      remediationProposals: proposals.map((proposal) => ({ ...proposal, _id: String(proposal._id) })),
    });
  }),
);

const updateSchema = z.object({
  status: z.enum(['open', 'acknowledged', 'accepted_risk', 'remediation_pending', 'resolved', 'false_positive', 'reopened']).optional(),
  statusReason: z.string().max(2000).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'informational']).optional(),
  tags: z.array(z.string().max(60)).max(20).optional(),
  riskAcceptedUntil: z.string().datetime().optional(),
});

findingsRouter.patch(
  '/:id',
  requirePermission('findings:write'),
  writeLimiter,
  validateParams(idParams),
  validateBody(updateSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof updateSchema>;
    const finding = await Finding.findById(params<{ id: string }>(req).id);
    if (!finding) throw errors.notFound('Finding not found');
    if (body.status) {
      if (body.status === 'accepted_risk' && !body.statusReason) {
        throw errors.badRequest('A reason is required when accepting risk');
      }
      if (body.status === 'resolved' && !body.statusReason) {
        throw errors.badRequest('A reason is required when manually resolving a finding');
      }
      finding.status = body.status;
      if (body.status === 'resolved') finding.resolvedAt = new Date();
      if (body.status === 'reopened') finding.resolvedAt = undefined;
      finding.statusReason = body.statusReason;
    }
    if (body.severity) finding.severity = body.severity;
    if (body.tags) finding.tags = body.tags;
    if (body.status === 'accepted_risk') {
      finding.riskAcceptedBy = req.user?.id as never;
      finding.riskAcceptedUntil = body.riskAcceptedUntil ? new Date(body.riskAcceptedUntil) : new Date(Date.now() + 90 * 86_400_000);
    }
    await finding.save();
    await recordAudit({
      action: 'findings.updated',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'finding', id: String(finding._id) },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: body,
    });
    res.json({ id: String(finding._id), status: finding.status, severity: finding.severity });
  }),
);

findingsRouter.post(
  '/:id/analyze',
  requirePermission('ai:analyze'),
  aiLimiter,
  validateParams(idParams),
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

// --------------------------------------------------------------- assessments

export const assessmentsRouter = Router();
assessmentsRouter.use(requireAuth);

assessmentsRouter.get(
  '/sources',
  requirePermission('assessments:read'),
  asyncHandler(async (_req, res) => {
    const { resolveIntegration } = await import('../integrations/service.js');
    const [wazuh, lynis, openscap, executor] = await Promise.all([
      resolveIntegration('wazuh'),
      resolveIntegration('lynis'),
      resolveIntegration('openscap'),
      resolveIntegration('executor'),
    ]);
    res.json({
      sources: assessmentSources().map((source) => ({
        ...source,
        available:
          source.id.startsWith('wazuh-') || source.id === 'osv'
            ? wazuh.enabled && wazuh.configured
            : source.id === 'lynis'
              ? lynis.enabled && lynis.configured && executor.configured
              : openscap.enabled && openscap.configured && executor.configured,
      })),
      wazuhVulnerabilityDetection:
        wazuh.settings.vulnerabilityDetection === true
          ? 'configured'
          : 'Wazuh vulnerability-detection is disabled in this deployment; vulnerability findings will be reported as unavailable rather than fabricated.',
    });
  }),
);

assessmentsRouter.get(
  '/',
  requirePermission('assessments:read'),
  validateQuery(
    z.object({
      page: z.coerce.number().int().min(1).max(10_000).optional(),
      pageSize: z.coerce.number().int().min(1).max(200).optional(),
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
      Assessment.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      Assessment.countDocuments(filter),
    ]);
    res.json(paginated(items.map((item) => ({ ...item, _id: String(item._id) })), total, page, pageSize));
  }),
);

assessmentsRouter.get(
  '/:id',
  requirePermission('assessments:read'),
  validateParams(idParams),
  asyncHandler(async (req, res) => {
    const assessment = await Assessment.findById(params<{ id: string }>(req).id).lean();
    if (!assessment) throw errors.notFound('Assessment not found');
    const findings = await Finding.find({ assessmentId: assessment._id }).sort({ severity: 1 }).limit(500).lean();
    res.json({
      ...assessment,
      _id: String(assessment._id),
      findings: findings.map((finding) => ({ ...finding, _id: String(finding._id) })),
    });
  }),
);

const runSchema = z.object({
  sources: z.array(z.enum(['wazuh-vulnerability', 'wazuh-sca', 'osv', 'lynis', 'openscap'])).max(5).optional(),
  assetIds: z.array(z.string().max(200)).max(100).optional(),
});

assessmentsRouter.post(
  '/run',
  requirePermission('assessments:run'),
  writeLimiter,
  validateBody(runSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof runSchema>;
    const result = await startAssessment({
      trigger: 'manual',
      sources: body.sources,
      assetIds: body.assetIds,
      actor: { userId: req.user?.id, email: req.user?.email, role: req.user?.role },
    });
    res.status(202).json({ ...result, message: 'Assessment queued. Poll the assessment for progress.' });
  }),
);
