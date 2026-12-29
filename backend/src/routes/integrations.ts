import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { integrationDefinitions } from '../integrations/definitions';
import {
  publicIntegration,
  publicIntegrations,
  saveIntegration,
  testAllIntegrations,
  testIntegration,
} from '../integrations/service';
import { recordAudit } from '../services/auditService';
import { params } from './helpers';

export const integrationsRouter = Router();
integrationsRouter.use(requireAuth);

function assertKnownKey(key: string): string {
  if (!Object.prototype.hasOwnProperty.call(integrationDefinitions, key)) {
    throw errors.notFound(`Unknown integration "${key}"`);
  }
  return key;
}

integrationsRouter.get(
  '/',
  requirePermission('integrations:read'),
  asyncHandler(async (_req, res) => {
    const items = await publicIntegrations();
    res.json({ items, categories: [...new Set(items.map((item) => item.category))] });
  }),
);

integrationsRouter.get(
  '/:key',
  requirePermission('integrations:read'),
  validateParams(z.object({ key: z.string().min(1).max(60) })),
  asyncHandler(async (req, res) => {
    res.json(await publicIntegration(assertKnownKey(params<{ key: string }>(req).key)));
  }),
);

const saveSchema = z.object({
  enabled: z.boolean().optional(),
  settings: z.record(z.string(), z.unknown()).optional(),
  secrets: z.record(z.string(), z.string()).optional(),
});

integrationsRouter.put(
  '/:key',
  requirePermission('integrations:write'),
  writeLimiter,
  validateParams(z.object({ key: z.string().min(1).max(60) })),
  validateBody(saveSchema),
  asyncHandler(async (req, res) => {
    const key = assertKnownKey(params<{ key: string }>(req).key);
    const body = req.body as z.infer<typeof saveSchema>;
    await saveIntegration(key, body, req.user?.id as never);
    await recordAudit({
      action: 'integrations.updated',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'integration', name: key },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: {
        enabled: body.enabled,
        settingsChanged: Object.keys(body.settings ?? {}),
        secretsChanged: Object.keys(body.secrets ?? {}).filter((field) => (body.secrets?.[field] ?? '') !== ''),
      },
    });
    res.json(await publicIntegration(key));
  }),
);

integrationsRouter.post(
  '/:key/test',
  requirePermission('integrations:test'),
  writeLimiter,
  validateParams(z.object({ key: z.string().min(1).max(60) })),
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const key = assertKnownKey(params<{ key: string }>(req).key);
    const result = await testIntegration(key);
    await recordAudit({
      action: 'integrations.tested',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'integration', name: key },
      outcome: result.state === 'connected' ? 'success' : 'failure',
      ip: req.ip,
      requestId: req.requestId,
      details: { state: result.state, message: result.message, latencyMs: result.latencyMs },
    });
    res.json(result);
  }),
);

integrationsRouter.post(
  '/test-all',
  requirePermission('integrations:test'),
  writeLimiter,
  validateBody(z.object({})),
  asyncHandler(async (req, res) => {
    const results = await testAllIntegrations();
    await recordAudit({
      action: 'integrations.tested_all',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: { results: results.map((result) => ({ key: result.key, state: result.state })) },
    });
    res.json({
      results,
      connected: results.filter((result) => result.state === 'connected').length,
      total: results.length,
    });
  }),
);
