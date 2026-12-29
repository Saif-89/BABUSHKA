import { Asset } from '../models/assets';
import { Alert, Incident } from '../models/alerts';
import { Finding } from '../models/findings';
import { WorkflowExecution } from '../models/platform';
import { errors } from '../core/errors';
import { randomId } from '../core/ids';
import { logger } from '../core/logger';
import { recordAudit } from './auditService';
import { resolveIntegration, recordIntegrationError } from '../integrations/service';
import { WazuhClient } from '../integrations/wazuh';

export interface AssetSyncResult {
  total: number;
  created: number;
  updated: number;
  failed: number;
  errors: Array<{ agent?: string; message: string }>;
  reconciled: Array<{ oldAssetId: string; newAssetId?: string; hostname?: string; action: string; alertsUpdated?: number; findingsRemoved?: number }>;
  durationMs: number;
}

export async function syncWazuhAssets(options: { userId?: string; email?: string; role?: string; refreshInventory?: boolean } = {}): Promise<AssetSyncResult> {
  const started = Date.now();
  const resolved = await resolveIntegration('wazuh');
  if (!resolved.enabled) throw errors.conflict('Wazuh integration is disabled');
  if (!resolved.configured) throw errors.conflict(`Wazuh is not configured: ${resolved.missing.join(', ')}`);
  const client = new WazuhClient(resolved);

  const executionId = randomId('wf');
  await WorkflowExecution.create({
    executionId,
    provider: 'babushka',
    workflowKey: 'inventory:sync',
    trigger: 'manual',
    status: 'running',
    startedAt: new Date(),
    requestedBy: options.userId,
  });

  const result: AssetSyncResult = { total: 0, created: 0, updated: 0, failed: 0, errors: [], reconciled: [], durationMs: 0 };
  try {
    const agents = await client.agents();
    result.total = agents.length;
    const now = new Date();
    for (const agent of agents) {
      try {
        const assetId = `wazuh:${agent.id}`;
        const hostname = agent.name || agent.id;
        const lastKeepAlive = agent.lastKeepAlive ? new Date(agent.lastKeepAlive) : undefined;
        const healthy = agent.status === 'active';
        const coverage = healthy
          ? lastKeepAlive && now.getTime() - lastKeepAlive.getTime() < 24 * 60 * 60 * 1000
            ? 'full'
            : 'partial'
          : agent.status === 'disconnected'
            ? 'none'
            : 'partial';
        const existing = await Asset.findOne({ assetId });
        const update = {
          assetId,
          source: 'wazuh' as const,
          hostname,
          ip: agent.ip,
          agent: {
            id: agent.id,
            name: agent.name,
            version: agent.version,
            status: agent.status,
            lastKeepAlive,
            registeredAt: agent.registerDate ? new Date(agent.registerDate) : undefined,
            group: agent.group ?? [],
          },
          os: {
            name: agent.os?.name,
            version: agent.os?.version,
            platform: agent.os?.platform,
            arch: agent.os?.arch,
          },
          monitoring: {
            ...(existing?.monitoring ?? {}),
            agentHealthy: healthy,
            coverage,
            lastSeenAt: lastKeepAlive ?? now,
          },
        };
        if (existing) {
          await Asset.updateOne({ assetId }, { $set: update });
          result.updated += 1;
        } else {
          await Asset.create({ ...update, criticality: 'medium', environment: 'unknown' });
          result.created += 1;
        }
        if (options.refreshInventory) {
          await refreshAssetInventory(assetId, { client }).catch((err) => {
            result.errors.push({ agent: agent.id, message: (err as Error).message });
          });
        }
      } catch (err) {
        result.failed += 1;
        result.errors.push({ agent: agent.id, message: (err as Error).message });
      }
    }
    // Reconcile assets whose Wazuh agent id no longer exists (for example after
    // the endpoint container was re-registered and received a new id). When a
    // current agent has the same hostname the record is migrated in place:
    // alerts are repointed, stale findings from the retired agent are removed
    // (the next assessment recreates them for the live agent) and incident
    // asset references follow the new asset.
    const currentIds = new Set(agents.map((agent) => `wazuh:${agent.id}`));
    const existingAssets = await Asset.find({ source: 'wazuh' }).select('assetId hostname agent _id').lean();
    for (const stale of existingAssets) {
      if (currentIds.has(stale.assetId)) continue;
      const successor = agents.find((agent) => agent.name.toLowerCase() === (stale.hostname ?? '').toLowerCase());
      if (!successor) {
        await Asset.updateOne(
          { _id: stale._id },
          { $set: { 'agent.status': 'disconnected', 'monitoring.agentHealthy': false, 'monitoring.coverage': 'none' } },
        );
        result.reconciled.push({ oldAssetId: stale.assetId, hostname: stale.hostname, action: 'marked_disconnected' });
        continue;
      }
      const newAssetId = `wazuh:${successor.id}`;
      const newAsset = await Asset.findOne({ assetId: newAssetId }).select('_id').lean();
      const alerts = await Alert.updateMany(
        { 'asset.assetId': stale.assetId },
        { $set: { 'asset.assetId': newAssetId, 'asset.agentId': successor.id } },
      );
      const findings = await Finding.deleteMany({ assetId: stale.assetId });
      if (newAsset && stale._id && String(newAsset._id) !== String(stale._id)) {
        const incidents = await Incident.find({ assets: stale._id }).select('_id').lean();
        for (const incident of incidents) {
          await Incident.updateOne({ _id: incident._id }, { $pull: { assets: stale._id } });
          await Incident.updateOne({ _id: incident._id }, { $addToSet: { assets: newAsset._id } });
        }
      }
      await Asset.deleteOne({ _id: stale._id });
      result.reconciled.push({
        oldAssetId: stale.assetId,
        newAssetId,
        hostname: stale.hostname,
        action: 'migrated_to_live_agent',
        alertsUpdated: alerts.modifiedCount,
        findingsRemoved: findings.deletedCount,
      });
    }
    result.durationMs = Date.now() - started;
    await WorkflowExecution.updateOne(
      { executionId },
      { $set: { status: result.failed > 0 ? 'failed' : 'succeeded', output: result, finishedAt: new Date(), durationMs: result.durationMs } },
    );
    await recordAudit({
      action: 'assets.sync',
      actor: options.userId
        ? { type: 'user', userId: options.userId, email: options.email, role: options.role as never }
        : { type: 'system', label: 'scheduler' },
      outcome: result.failed > 0 ? 'failure' : 'success',
      details: result,
    });
    return result;
  } catch (err) {
    await recordIntegrationError('wazuh', (err as Error).message);
    await WorkflowExecution.updateOne(
      { executionId },
      { $set: { status: 'failed', error: (err as Error).message.slice(0, 1000), finishedAt: new Date(), durationMs: Date.now() - started } },
    );
    await recordAudit({
      action: 'assets.sync',
      actor: { type: 'system', label: 'inventory' },
      outcome: 'failure',
      details: { error: (err as Error).message },
    });
    throw err;
  }
}

export async function refreshAssetInventory(
  assetId: string,
  options: { client?: WazuhClient } = {},
): Promise<{ packages: number; ports: number; os: Record<string, unknown> | null }> {
  const asset = await Asset.findOne({ assetId });
  if (!asset) throw errors.notFound('Asset not found');
  if (!asset.agent?.id) throw errors.badRequest('Asset has no Wazuh agent id');
  let client = options.client;
  if (!client) {
    const resolved = await resolveIntegration('wazuh');
    if (!resolved.enabled || !resolved.configured) throw errors.conflict('Wazuh is not configured');
    client = new WazuhClient(resolved);
  }
  const [os, packages, ports] = await Promise.all([
    client.osInventory(asset.agent.id).catch(() => null),
    client.packages(asset.agent.id).catch((err) => {
      logger.warn({ err, assetId }, 'package inventory failed');
      return [];
    }),
    client.ports(asset.agent.id).catch((err) => {
      logger.warn({ err, assetId }, 'port inventory failed');
      return [];
    }),
  ]);
  const update: Record<string, unknown> = {
    'inventory.lastSyncedAt': new Date(),
    'inventory.packageCount': packages.length,
    'inventory.portCount': ports.length,
    'inventory.packages': packages.slice(0, 5000),
    'inventory.ports': ports.slice(0, 1000),
    'monitoring.lastSeenAt': new Date(),
  };
  if (os) {
    const record = os as {
      os?: { name?: unknown; version?: unknown; platform?: unknown };
      name?: unknown;
      version?: unknown;
      platform?: unknown;
      architecture?: unknown;
      arch?: unknown;
      kernel?: unknown;
    };
    const nested = record.os ?? {};
    update.os = {
      name: typeof nested.name === 'string' ? nested.name : typeof record.name === 'string' ? record.name : asset.os?.name,
      version:
        typeof nested.version === 'string' ? nested.version : typeof record.version === 'string' ? record.version : asset.os?.version,
      platform:
        typeof nested.platform === 'string'
          ? nested.platform
          : typeof record.platform === 'string'
            ? record.platform
            : asset.os?.platform,
      arch:
        typeof record.architecture === 'string'
          ? record.architecture
          : typeof record.arch === 'string'
            ? record.arch
            : asset.os?.arch,
      kernel: typeof record.kernel === 'string' ? record.kernel : undefined,
    };
  }
  await Asset.updateOne({ assetId }, { $set: update });
  return { packages: packages.length, ports: ports.length, os };
}

export async function assetSummary(): Promise<{
  total: number;
  healthyAgents: number;
  disconnectedAgents: number;
  neverConnected: number;
  coverage: Record<string, number>;
  byOs: Array<{ name: string; count: number }>;
  byCriticality: Array<{ name: string; count: number }>;
}> {
  const [total, healthyAgents, disconnectedAgents, neverConnected, coverage, byOs, byCriticality] = await Promise.all([
    Asset.countDocuments({}),
    Asset.countDocuments({ 'monitoring.agentHealthy': true }),
    Asset.countDocuments({ 'agent.status': 'disconnected' }),
    Asset.countDocuments({ 'agent.status': 'never_connected' }),
    Asset.aggregate([{ $group: { _id: '$monitoring.coverage', count: { $sum: 1 } } }]),
    Asset.aggregate([{ $group: { _id: '$os.name', count: { $sum: 1 } } }, { $sort: { count: -1 } }, { $limit: 10 }]),
    Asset.aggregate([{ $group: { _id: '$criticality', count: { $sum: 1 } } }]),
  ]);
  return {
    total,
    healthyAgents,
    disconnectedAgents,
    neverConnected,
    coverage: Object.fromEntries(coverage.map((entry) => [String(entry._id ?? 'unknown'), entry.count])),
    byOs: byOs.map((entry) => ({ name: String(entry._id ?? 'unknown'), count: entry.count })),
    byCriticality: byCriticality.map((entry) => ({ name: String(entry._id ?? 'unknown'), count: entry.count })),
  };
}
