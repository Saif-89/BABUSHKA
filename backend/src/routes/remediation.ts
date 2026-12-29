import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { aiLimiter, remediationLimiter, writeLimiter } from '../middleware/rateLimit';
import {
  createAiProposal,
  createManualProposal,
  decideProposal,
  executeProposal,
  getProposal,
  listExecutions,
  listProposals,
  proposalStats,
  revalidateProposal,
  verifyProposal,
} from '../services/remediationService';
import { actorOf, params, query } from './helpers';

export const remediationRouter = Router();
remediationRouter.use(requireAuth);

const proposalIdParams = z.object({ proposalId: z.string().min(1).max(64) });

remediationRouter.get(
  '/proposals',
  requirePermission('remediation:read'),
  validateQuery(
    z.object({
      status: z.string().max(200).optional(),
      assetId: z.string().max(200).optional(),
      findingId: z.string().max(64).optional(),
      limit: z.coerce.number().int().min(1).max(200).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const q = query<{ status?: string; assetId?: string; findingId?: string; limit?: number }>(req);
    const items = await listProposals(q);
    res.json({ items });
  }),
);

remediationRouter.get(
  '/stats',
  requirePermission('remediation:read'),
  asyncHandler(async (_req, res) => {
    res.json(await proposalStats());
  }),
);

remediationRouter.get(
  '/executions',
  requirePermission('remediation:read'),
  validateQuery(z.object({ limit: z.coerce.number().int().min(1).max(200).optional() })),
  asyncHandler(async (req, res) => {
    const q = query<{ limit?: number }>(req);
    res.json({ items: await listExecutions(q.limit ?? 50) });
  }),
);

remediationRouter.get(
  '/proposals/:proposalId',
  requirePermission('remediation:read'),
  validateParams(proposalIdParams),
  asyncHandler(async (req, res) => {
    res.json(await getProposal(params<{ proposalId: string }>(req).proposalId));
  }),
);

const aiProposalSchema = z.object({
  findingId: z.string().min(1).max(64),
  notes: z.string().max(2000).optional(),
  analysisId: z.string().max(64).optional(),
});

remediationRouter.post(
  '/proposals/ai',
  requirePermission('remediation:propose'),
  aiLimiter,
  validateBody(aiProposalSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof aiProposalSchema>;
    const result = await createAiProposal(body.findingId, actorOf(req), {
      notes: body.notes,
      analysisId: body.analysisId,
    });
    res.status(201).json({
      ...result,
      message:
        'Proposal stored. A human approver must review the script and independent validation result before anything can run.',
    });
  }),
);

const manualProposalSchema = z.object({
  findingId: z.string().min(1).max(64),
  title: z.string().min(5).max(200),
  summary: z.string().min(10).max(2000),
  language: z.enum(['bash', 'ansible', 'config']),
  content: z.string().min(10).max(65536),
  riskLevel: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  targetOs: z.string().max(200).optional(),
  purpose: z.string().max(1000).optional(),
  rollbackSteps: z.array(z.string().max(400)).max(10).optional(),
});

remediationRouter.post(
  '/proposals',
  requirePermission('remediation:propose'),
  writeLimiter,
  validateBody(manualProposalSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof manualProposalSchema>;
    const result = await createManualProposal(body.findingId, actorOf(req), body);
    res.status(201).json(result);
  }),
);

remediationRouter.post(
  '/proposals/:proposalId/revalidate',
  requirePermission('remediation:propose'),
  writeLimiter,
  validateParams(proposalIdParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const result = await revalidateProposal(params<{ proposalId: string }>(req).proposalId, actorOf(req));
    res.json(result);
  }),
);

const decisionSchema = z.object({
  decision: z.enum(['approve', 'reject', 'request_modification', 'defer', 'accept_risk']),
  comment: z.string().max(2000).optional(),
});

remediationRouter.post(
  '/proposals/:proposalId/decision',
  requirePermission('remediation:approve'),
  writeLimiter,
  validateParams(proposalIdParams),
  validateBody(decisionSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof decisionSchema>;
    const result = await decideProposal(
      params<{ proposalId: string }>(req).proposalId,
      body.decision,
      actorOf(req),
      body.comment,
    );
    res.json({
      ...result,
      executed: false,
      message:
        body.decision === 'approve'
          ? 'Approved. Execution is a separate permission and remains a manual action.'
          : 'Decision recorded.',
    });
  }),
);

remediationRouter.post(
  '/proposals/:proposalId/execute',
  requirePermission('remediation:execute'),
  remediationLimiter,
  validateParams(proposalIdParams),
  validateBody(z.object({ confirmScriptHash: z.string().min(16).max(128) })),
  asyncHandler(async (req, res) => {
    const body = req.body as { confirmScriptHash: string };
    const detail = await getProposal(params<{ proposalId: string }>(req).proposalId);
    const script = detail.script as { hash?: string } | undefined;
    if (!script?.hash || script.hash !== body.confirmScriptHash) {
      throw errors.conflict('Confirmation hash does not match the stored script. Re-open the proposal and confirm again.');
    }
    const result = await executeProposal(params<{ proposalId: string }>(req).proposalId, actorOf(req));
    res.json(result);
  }),
);

remediationRouter.post(
  '/proposals/:proposalId/verify',
  requirePermission('remediation:execute'),
  remediationLimiter,
  validateParams(proposalIdParams),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const result = await verifyProposal(params<{ proposalId: string }>(req).proposalId, actorOf(req));
    res.json(result);
  }),
);
