import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { resolveIntegration, recordIntegrationError } from '../integrations/service';
import { DfirClient } from '../integrations/dfir';
import { Alert } from '../models/alerts';
import { Asset } from '../models/assets';
import { Decision } from '../models/decisions';
import { recordAudit } from '../services/auditService';
import { actorOf, params } from './helpers';

export const dfirRouter = Router();
dfirRouter.use(requireAuth);

async function dfirClient(): Promise<{ client: DfirClient; integration: Awaited<ReturnType<typeof resolveIntegration>> }> {
  const integration = await resolveIntegration('dfir');
  if (!integration.enabled || !integration.configured) {
    throw errors.notConfigured(`Velociraptor DFIR (${integration.missing.join(', ') || 'disabled'})`);
  }
  const client = new DfirClient(integration);
  if (!client.isConfigured()) throw errors.notConfigured('Velociraptor DFIR');
  return { client, integration };
}

dfirRouter.get(
  '/overview',
  requirePermission('dfir:read'),
  asyncHandler(async (_req, res) => {
    const integration = await resolveIntegration('dfir');
    const base = {
      integration: {
        enabled: integration.enabled,
        configured: integration.configured,
        state: integration.status.state,
        message: integration.status.message,
        lastCheckedAt: integration.status.lastCheckedAt,
        lastSuccessAt: integration.status.lastSuccessAt,
        missing: integration.missing,
      },
      generatedAt: new Date(),
    };
    if (!integration.enabled || !integration.configured) {
      res.json({ ...base, connected: false, error: `Velociraptor DFIR is not connected (${integration.missing.join(', ') || 'disabled'})`, clients: [], collections: [], artifacts: [] });
      return;
    }
    try {
      const client = new DfirClient(integration);
      const [clients, collections, artifacts, recentNetworkAlerts, assets, recentDecisions] = await Promise.all([
        client.listClients(),
        client.listCollections(),
        client.listArtifacts(),
        Alert.find({ source: { $in: ['suricata', 'wazuh'] }, eventType: { $in: ['network', 'malware', 'web_attack', 'brute_force'] } })
          .sort({ timestamp: -1 })
          .limit(8)
          .select('eventId source eventType severity timestamp rule.description asset.hostname asset.ip workflow decisionId isTest')
          .lean(),
        Asset.find({}).select('assetId hostname ip os agent criticality').lean(),
        Decision.find({}).sort({ createdAt: -1 }).limit(5).select('decisionId title status severity srcIp targetHostname createdAt').lean(),
      ]);
      const onlineCutoff = Date.now() - 5 * 60 * 1000;
      const byRecency = [...clients].sort((a, b) => String(b.lastSeenAt ?? '').localeCompare(String(a.lastSeenAt ?? '')));
      const coverage = assets.map((asset) => {
        const host = asset.hostname.toLowerCase();
        const match = byRecency.find((entry) => entry.hostname.toLowerCase() === host || entry.fqdn.toLowerCase().startsWith(`${host}.`));
        return {
          assetId: asset.assetId,
          hostname: asset.hostname,
          ip: asset.ip,
          os: asset.os?.name ? `${asset.os.name} ${asset.os.version ?? ''}`.trim() : 'unknown OS',
          wazuhAgent: asset.agent?.id ?? null,
          wazuhStatus: asset.agent?.status ?? 'unknown',
          velociraptorClientId: match?.id ?? null,
          velociraptorLastSeenAt: match?.lastSeenAt ?? null,
          velociraptorOnline: Boolean(match?.lastSeenAt && Date.parse(match.lastSeenAt) >= onlineCutoff),
          edrCovered: Boolean(match),
        };
      });
      res.json({
        ...base,
        connected: true,
        clients,
        collections: collections.slice(0, 50),
        artifacts,
        coverage,
        recentNetworkAlerts: recentNetworkAlerts.map((alert) => ({ ...alert, _id: String(alert._id) })),
        recentDecisions: recentDecisions.map((decision) => ({ ...decision, _id: String(decision._id) })),
      });
    } catch (err) {
      await recordIntegrationError('dfir', (err as Error).message);
      res.json({ ...base, connected: false, error: (err as Error).message, clients: [], collections: [], artifacts: [], coverage: [], recentNetworkAlerts: [], recentDecisions: [] });
    }
  }),
);

dfirRouter.get(
  '/clients',
  requirePermission('dfir:read'),
  asyncHandler(async (_req, res) => {
    const { client } = await dfirClient();
    res.json({ clients: await client.listClients() });
  }),
);

dfirRouter.get(
  '/artifacts',
  requirePermission('dfir:read'),
  asyncHandler(async (_req, res) => {
    const { client } = await dfirClient();
    res.json({ artifacts: await client.listArtifacts() });
  }),
);

dfirRouter.get(
  '/collections',
  requirePermission('dfir:read'),
  asyncHandler(async (_req, res) => {
    const { client } = await dfirClient();
    res.json({ collections: await client.listCollections() });
  }),
);

const clientParams = z.object({ clientId: z.string().regex(/^C\.[A-Za-z0-9]{6,32}$/, 'Invalid Velociraptor client id') });

dfirRouter.get(
  '/clients/:clientId/flows',
  requirePermission('dfir:read'),
  validateParams(clientParams),
  asyncHandler(async (req, res) => {
    const { client } = await dfirClient();
    res.json({ flows: await client.listFlows(params<{ clientId: string }>(req).clientId) });
  }),
);

const collectSchema = z.object({
  artifact: z.string().min(3).max(120),
  reason: z.string().min(3).max(500),
  waitMs: z.number().int().min(1000).max(60000).optional(),
});

dfirRouter.post(
  '/clients/:clientId/collect',
  requirePermission('dfir:collect'),
  writeLimiter,
  validateParams(clientParams),
  validateBody(collectSchema),
  asyncHandler(async (req, res) => {
    const { client } = await dfirClient();
    const clientId = params<{ clientId: string }>(req).clientId;
    const body = req.body as z.infer<typeof collectSchema>;
    const actor = actorOf(req);
    const allowed = await client.listArtifacts();
    if (!allowed.some((artifact) => artifact.name === body.artifact)) {
      throw errors.badRequest(`Artifact "${body.artifact}" is not in the DFIR allow-list`);
    }
    try {
      const result = await client.collect({
        clientId,
        artifact: body.artifact,
        reason: body.reason,
        requestedBy: actor.email,
        waitMs: body.waitMs ?? 15000,
      });
      await recordAudit({
        action: 'dfir.collection_requested',
        actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
        resource: { type: 'asset', id: clientId },
        outcome: 'success',
        ip: req.ip,
        requestId: req.requestId,
        details: { artifact: body.artifact, reason: body.reason, collectionId: result.collection.id, flowId: result.collection.flowId, state: result.collection.state, rowCount: result.rowCount },
      });
      res.status(201).json(result);
    } catch (err) {
      await recordIntegrationError('dfir', (err as Error).message);
      await recordAudit({
        action: 'dfir.collection_requested',
        actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
        resource: { type: 'asset', id: clientId },
        outcome: 'failure',
        details: { artifact: body.artifact, error: (err as Error).message },
      });
      throw errors.unavailable('Velociraptor DFIR', (err as Error).message);
    }
  }),
);

dfirRouter.get(
  '/collections/:id/results',
  requirePermission('dfir:read'),
  validateParams(z.object({ id: z.string().min(2).max(120) })),
  asyncHandler(async (req, res) => {
    const { client } = await dfirClient();
    res.json(await client.collectionResults(params<{ id: string }>(req).id, 500));
  }),
);
