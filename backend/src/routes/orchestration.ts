import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler } from '../core/http';
import { errors } from '../core/errors';
import { requireServiceToken } from '../middleware/rbac';
import { validateBody, validateParams } from '../middleware/validate';
import { WorkflowExecution } from '../models/platform';
import { Alert } from '../models/alerts';
import { Decision } from '../models/decisions';
import { Assessment } from '../models/findings';
import { HuntingCampaign } from '../models/hunting';
import { createDecisionFromEvent } from '../services/decisionService';
import { startAssessment } from '../services/assessmentService';
import { startHunt } from '../services/huntingService';
import { syncIntelSource } from '../services/intelService';
import { createAiProposal } from '../services/remediationService';
import { platformHealth } from '../services/healthService';
import { params } from './helpers';

/**
 * Service-to-service orchestration API for Tracecat workflows. Every route is
 * gated by BABUSHKA_SERVICE_TOKEN and never exposes human approval decisions.
 */
export const orchestrationRouter = Router();
orchestrationRouter.use(requireServiceToken);

orchestrationRouter.get(
  '/status',
  asyncHandler(async (_req, res) => {
    const health = await platformHealth();
    res.json({
      status: health.status,
      integrations: health.integrations,
      scheduler: health.scheduler,
    });
  }),
);

const runAssessmentSchema = z.object({
  sources: z.array(z.string().max(80)).max(6).optional(),
  assetIds: z.array(z.string().max(200)).max(200).optional(),
  workflowExecutionId: z.string().max(120).optional(),
});

orchestrationRouter.post(
  '/assessments/run',
  validateBody(runAssessmentSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof runAssessmentSchema>;
    const assessment = await startAssessment({
      trigger: 'orchestration',
      sources: body.sources,
      assetIds: body.assetIds,
      actor: { service: 'tracecat' },
    });
    if (body.workflowExecutionId) {
      await WorkflowExecution.updateOne(
        { executionId: body.workflowExecutionId },
        {
          $set: {
            status: 'running',
            relatedType: 'assessment',
            relatedId: assessment.assessmentId,
            startedAt: new Date(),
          },
        },
      ).catch(() => undefined);
    }
    res.status(202).json(assessment);
  }),
);

const runHuntSchema = z.object({
  scenarios: z.array(z.string().max(120)).max(20).optional(),
  hours: z.number().int().min(1).max(720).optional(),
  workflowExecutionId: z.string().max(120).optional(),
});

orchestrationRouter.post(
  '/hunts/run',
  validateBody(runHuntSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof runHuntSchema>;
    const hunt = await startHunt({
      scenarios: body.scenarios,
      hours: body.hours,
      trigger: 'orchestration',
      actor: { service: 'tracecat' },
    });
    if (body.workflowExecutionId) {
      await WorkflowExecution.updateOne(
        { executionId: body.workflowExecutionId },
        { $set: { status: 'running', relatedType: 'hunting_campaign', relatedId: hunt.campaignId, startedAt: new Date() } },
      ).catch(() => undefined);
    }
    res.status(202).json(hunt);
  }),
);

orchestrationRouter.post(
  '/intel/sync/:source',
  validateParams(z.object({ source: z.enum(['otx', 'taxii']) })),
  validateBody(z.object({ maxPages: z.number().int().min(1).max(100).optional() })),
  asyncHandler(async (req, res) => {
    const source = params<{ source: 'otx' | 'taxii' }>(req).source;
    const body = req.body as { maxPages?: number };
    const result = await syncIntelSource(source, { maxPages: body.maxPages, triggeredBy: { role: 'system' } });
    res.json(result);
  }),
);

orchestrationRouter.post(
  '/remediation/proposals',
  validateBody(
    z.object({
      findingId: z.string().min(1).max(64),
      notes: z.string().max(2000).optional(),
    }),
  ),
  asyncHandler(async (req, res) => {
    const body = req.body as { findingId: string; notes?: string };
    const result = await createAiProposal(body.findingId, { role: 'system' }, { notes: body.notes });
    res.status(201).json({
      ...result,
      approvalRequired: true,
      note: 'Tracecat can request a proposal but cannot approve or execute remediation.',
    });
  }),
);

const runStatusSchema = z.object({
  status: z.enum(['running', 'succeeded', 'failed', 'skipped', 'pending_callback']),
  output: z.unknown().optional(),
  error: z.string().max(4000).optional(),
});

orchestrationRouter.patch(
  '/workflows/:executionId',
  validateParams(z.object({ executionId: z.string().min(1).max(120) })),
  validateBody(runStatusSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof runStatusSchema>;
    const execution = await WorkflowExecution.findOne({ executionId: params<{ executionId: string }>(req).executionId });
    if (!execution) throw errors.notFound('Workflow execution not found');
    execution.status = body.status;
    execution.output = body.output;
    execution.error = body.error;
    execution.finishedAt = new Date();
    execution.durationMs = execution.startedAt ? Date.now() - execution.startedAt.getTime() : undefined;
    await execution.save();
    // Keep the originating alert's workflow badge in sync with the provider callback.
    if (execution.relatedType === 'alert' && execution.relatedId) {
      await Alert.updateOne(
        { _id: execution.relatedId },
        {
          $set: {
            'workflow.status': body.status,
            'workflow.error': body.error?.slice(0, 500),
          },
        },
      ).catch(() => undefined);
    }
    // Shuffle prevention workflow callbacks update the alert's prevention badge
    // and the Decision Desk item created by the prevention check.
    if (execution.relatedType === 'alert_prevention') {
      if (execution.relatedId) {
        await Alert.updateOne(
          { _id: execution.relatedId },
          {
            $set: {
              'workflow.shuffleStatus': body.status,
              'workflow.shuffleError': body.error?.slice(0, 500),
            },
          },
        ).catch(() => undefined);
      }
      const output = body.output && typeof body.output === 'object' ? (body.output as Record<string, unknown>) : {};
      const decisionId = typeof output.decision_id === 'string' ? output.decision_id : undefined;
      if (decisionId) {
        await Decision.updateOne(
          { decisionId },
          { $set: { workflowStatus: body.status, workflowExecutionId: execution.executionId } },
        ).catch(() => undefined);
      }
    }
    res.json({ executionId: execution.executionId, status: execution.status });
  }),
);

/**
 * Prevention check invoked by the Shuffle "Babushka Prevention" workflow.
 * Evaluates the event context, ensures a Decision Desk item exists for the
 * alert (idempotent per eventId) and returns the triage checks + recommended
 * actions. It never approves or executes containment.
 */
orchestrationRouter.post(
  '/prevention/check',
  validateBody(z.record(z.string(), z.unknown())),
  asyncHandler(async (req, res) => {
    const body = req.body as Record<string, unknown>;
    const executionId = typeof body.execution_id === 'string' ? body.execution_id : undefined;
    const result = await createDecisionFromEvent(body, { executionId, provider: 'shuffle' });
    const decision = result.decision as Record<string, unknown>;
    res.status(result.duplicate ? 200 : 201).json({
      decision_id: decision.decisionId,
      duplicate: result.duplicate,
      status: decision.status,
      severity: decision.severity,
      src_ip: decision.srcIp ?? null,
      target_hostname: decision.targetHostname ?? null,
      target_agent_id: decision.targetAgentId ?? null,
      checks: decision.checks,
      recommended_actions: decision.recommendedActions,
      requires_human_approval: true,
      execution_id: decision.workflowExecutionId ?? executionId ?? null,
      decision,
    });
  }),
);

const resultsQuerySchema = z.object({
  type: z.enum(['assessment', 'hunt']),
  id: z.string().min(1).max(64),
});

orchestrationRouter.get(
  '/results',
  asyncHandler(async (req, res) => {
    const parsed = resultsQuerySchema.safeParse(req.query);
    if (!parsed.success) throw errors.badRequest('type and id are required');
    if (parsed.data.type === 'assessment') {
      const assessment = await Assessment.findById(parsed.data.id).lean();
      if (!assessment) throw errors.notFound('Assessment not found');
      res.json(assessment);
      return;
    }
    const campaign = await HuntingCampaign.findById(parsed.data.id).lean();
    if (!campaign) throw errors.notFound('Hunt campaign not found');
    res.json(campaign);
  }),
);
