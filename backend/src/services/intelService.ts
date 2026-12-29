import { ThreatIndicator } from '../models/intel';
import { WorkflowExecution, Integration } from '../models/platform';
import { errors } from '../core/errors';
import { sha256Hex } from '../core/crypto';
import { logger } from '../core/logger';
import { randomId } from '../core/ids';
import { isPrivateIp, isUpdatableObservableType, type Observable } from '../utils/network';
import { resolveIntegration, recordIntegrationError } from '../integrations/service';
import { OtxClient } from '../integrations/otx';
import { TaxiiClient } from '../integrations/taxii';
import type { IntelSyncResult, NormalizedIndicator } from '../integrations/intelTypes';
import { recordAudit } from './auditService';

export interface IntelMatch {
  indicatorId: string;
  type: string;
  value: string;
  confidence: number;
  sources: Array<{ source: string; confidence?: number; firstSeen?: Date; lastSeen?: Date; reference?: string }>;
  tags: string[];
  expired: boolean;
  expiresAt?: Date;
  firstSeen?: Date;
  lastSeen?: Date;
}

export interface UpsertStats {
  created: number;
  updated: number;
  skipped: number;
}

function indicatorIdFor(type: string, value: string): string {
  return `INTEL-${sha256Hex(`${type}|${value}`).slice(0, 16)}`;
}

/**
 * Merge indicators into the shared repository.
 * One document exists per (type, value); source provenance is merged into the
 * sources array, so repeated syncs update freshness instead of duplicating rows.
 */
export async function upsertIndicators(indicators: NormalizedIndicator[]): Promise<UpsertStats> {
  const stats: UpsertStats = { created: 0, updated: 0, skipped: 0 };
  if (indicators.length === 0) return stats;

  // Deduplicate within the batch, keeping the strongest confidence and latest sighting.
  const merged = new Map<string, NormalizedIndicator>();
  for (const indicator of indicators) {
    if (!indicator.type || !indicator.value) {
      stats.skipped += 1;
      continue;
    }
    if (indicator.type === 'ipv4' || indicator.type === 'ipv6') {
      if (!indicator.value) {
        stats.skipped += 1;
        continue;
      }
    }
    const key = `${indicator.type}|${indicator.value}|${indicator.source}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, indicator);
      continue;
    }
    merged.set(key, {
      ...existing,
      confidence: Math.max(existing.confidence ?? 0, indicator.confidence ?? 0) || undefined,
      confidenceBasis: existing.confidenceBasis ?? indicator.confidenceBasis,
      firstSeen: minDate(existing.firstSeen, indicator.firstSeen),
      lastSeen: maxDate(existing.lastSeen, indicator.lastSeen),
      expiresAt: maxDate(existing.expiresAt, indicator.expiresAt),
      tags: [...new Set([...(existing.tags ?? []), ...(indicator.tags ?? [])])].slice(0, 30),
      campaigns: [...new Set([...(existing.campaigns ?? []), ...(indicator.campaigns ?? [])])].slice(0, 20),
      malwareFamilies: [...new Set([...(existing.malwareFamilies ?? []), ...(indicator.malwareFamilies ?? [])])].slice(0, 20),
    });
  }

  const operations = [...merged.values()].map((indicator) => {
    const sourceEntry = {
      source: indicator.source,
      sourceId: indicator.sourceId,
      confidence: indicator.confidence,
      confidenceBasis: indicator.confidenceBasis,
      firstSeen: indicator.firstSeen,
      lastSeen: indicator.lastSeen ?? new Date(),
      expiresAt: indicator.expiresAt,
      reference: indicator.reference,
      feed: indicator.sourceId,
      tags: (indicator.tags ?? []).slice(0, 20),
      collectedAt: new Date(),
    };
    const pipeline: Record<string, unknown>[] = [
      {
        $set: {
          type: indicator.type,
          value: indicator.value,
          indicatorId: { $ifNull: ['$indicatorId', indicatorIdFor(indicator.type, indicator.value)] },
          active: true,
          rawReference: indicator.reference ?? '$rawReference',
          sources: {
            $concatArrays: [
              {
                $filter: {
                  input: { $ifNull: ['$sources', []] },
                  as: 'source',
                  cond: { $ne: ['$$source.source', indicator.source] },
                },
              },
              [sourceEntry],
            ],
          },
          tags: { $setUnion: [{ $ifNull: ['$tags', []] }, (indicator.tags ?? []).slice(0, 20)] },
          campaigns: { $setUnion: [{ $ifNull: ['$campaigns', []] }, (indicator.campaigns ?? []).slice(0, 20)] },
          malwareFamilies: { $setUnion: [{ $ifNull: ['$malwareFamilies', []] }, (indicator.malwareFamilies ?? []).slice(0, 20)] },
          firstSeen: {
            $cond: [
              { $or: [{ $eq: [{ $type: '$firstSeen' }, 'missing'] }, { $eq: ['$firstSeen', null] }] },
              indicator.firstSeen ?? indicator.lastSeen ?? new Date(),
              {
                $cond: [
                  { $eq: [indicator.firstSeen, null] },
                  '$firstSeen',
                  { $min: ['$firstSeen', indicator.firstSeen] },
                ],
              },
            ],
          },
          lastSeen: {
            $cond: [
              { $or: [{ $eq: [{ $type: '$lastSeen' }, 'missing'] }, { $eq: ['$lastSeen', null] }] },
              indicator.lastSeen ?? new Date(),
              { $max: ['$lastSeen', indicator.lastSeen ?? new Date()] },
            ],
          },
          expiresAt: {
            $cond: [
              { $or: [{ $eq: [{ $type: '$expiresAt' }, 'missing'] }, { $eq: ['$expiresAt', null] }] },
              indicator.expiresAt ?? null,
              indicator.expiresAt ? { $max: ['$expiresAt', indicator.expiresAt] } : '$expiresAt',
            ],
          },
        },
      },
      {
        $set: {
          confidence: { $ifNull: [{ $max: '$sources.confidence' }, 0] },
          confidenceBasis: 'aggregate',
        },
      },
    ];
    return {
      updateOne: {
        filter: { type: indicator.type, value: indicator.value },
        update: pipeline,
        upsert: true,
      },
    };
  });

  for (let index = 0; index < operations.length; index += 500) {
    const batch = operations.slice(index, index + 500);
    try {
      const result = await ThreatIndicator.bulkWrite(batch, { ordered: false });
      stats.created += result.upsertedCount ?? 0;
      stats.updated += result.modifiedCount ?? 0;
    } catch (err) {
      const bulkError = err as { writeErrors?: unknown[]; result?: { upsertedCount?: number; modifiedCount?: number } };
      if (bulkError.writeErrors && bulkError.result) {
        stats.created += bulkError.result.upsertedCount ?? 0;
        stats.updated += bulkError.result.modifiedCount ?? 0;
        stats.skipped += bulkError.writeErrors.length;
        logger.warn({ errors: bulkError.writeErrors.length }, 'intel bulk upsert had partial failures');
      } else {
        throw err;
      }
    }
  }
  return stats;
}

function minDate(a?: Date, b?: Date): Date | undefined {
  if (!a) return b;
  if (!b) return a;
  return a < b ? a : b;
}

function maxDate(a?: Date, b?: Date): Date | undefined {
  if (!a) return b;
  if (!b) return a;
  return a > b ? a : b;
}

export async function lookupObservables(observables: Observable[]): Promise<IntelMatch[]> {
  if (observables.length === 0) return [];
  const now = new Date();
  const clauses = observables.slice(0, 100).map((observable) => ({ type: observable.type, value: observable.value }));
  const docs = await ThreatIndicator.find({ active: true, $or: clauses })
    .limit(200)
    .lean();
  return docs.map((doc) => ({
    indicatorId: doc.indicatorId,
    type: doc.type,
    value: doc.value,
    confidence: doc.confidence ?? 0,
    sources: (doc.sources ?? []).map((source) => ({
      source: source.source,
      confidence: source.confidence ?? undefined,
      firstSeen: source.firstSeen ?? undefined,
      lastSeen: source.lastSeen ?? undefined,
      reference: source.reference ?? undefined,
    })),
    tags: doc.tags ?? [],
    expired: Boolean(doc.expiresAt && doc.expiresAt < now),
    expiresAt: doc.expiresAt ?? undefined,
    firstSeen: doc.firstSeen ?? undefined,
    lastSeen: doc.lastSeen ?? undefined,
  }));
}

export async function recordIndicatorMatch(indicatorIds: string[]): Promise<void> {
  if (indicatorIds.length === 0) return;
  await ThreatIndicator.updateMany(
    { indicatorId: { $in: indicatorIds } },
    { $inc: { matchCount: 1 }, $set: { lastMatchedAt: new Date() } },
  ).catch((err) => logger.warn({ err }, 'failed to update indicator match counters'));
}

export interface ExternalCheck {
  provider: string;
  indicator: string;
  status: string;
  summary: string;
  checkedAt: Date;
}

/**
 * Enrich alert observables with external OTX context. This is context only:
 * Babushka never auto-blocks based on an OTX match.
 */
export async function externalOtxLookup(observables: Observable[], maxLookups = 3): Promise<{ checks: ExternalCheck[]; errors: string[] }> {
  const checks: ExternalCheck[] = [];
  const errors: string[] = [];
  const resolved = await resolveIntegration('otx');
  if (!resolved.enabled || !resolved.configured) {
    return { checks, errors: ['OTX is not configured; external enrichment skipped'] };
  }
  const client = new OtxClient(resolved);
  const candidates = observables
    .filter((observable) => isUpdatableObservableType(observable.type))
    .filter((observable) => !(observable.type !== 'domain' && isPrivateIp(observable.value)))
    .slice(0, maxLookups);
  for (const observable of candidates) {
    try {
      const data = await client.lookupIndicator(observable.type, observable.value);
      const pulseInfo = (data.pulse_info as { count?: number; pulses?: Array<{ name?: string; tags?: string[] }> } | undefined) ?? {};
      const pulseCount = Number(pulseInfo.count ?? 0);
      checks.push({
        provider: 'otx',
        indicator: `${observable.type}:${observable.value}`,
        status: pulseCount > 0 ? 'found' : 'not_found',
        summary:
          pulseCount > 0
            ? `${pulseCount} OTX pulse(s) reference this indicator (context only, not a verdict)`
            : 'No OTX pulse references this indicator',
        checkedAt: new Date(),
      });
    } catch (err) {
      errors.push(`OTX lookup for ${observable.type}:${observable.value} failed: ${(err as Error).message}`);
      checks.push({
        provider: 'otx',
        indicator: `${observable.type}:${observable.value}`,
        status: 'error',
        summary: (err as Error).message.slice(0, 300),
        checkedAt: new Date(),
      });
    }
  }
  return { checks, errors };
}

export async function syncIntelSource(
  source: 'otx' | 'taxii',
  options: { triggeredBy?: { userId?: string; email?: string; role?: string }; maxPages?: number } = {},
): Promise<IntelSyncResult & UpsertStats> {
  const resolved = await resolveIntegration(source);
  if (!resolved.enabled) throw errors.conflict(`${source.toUpperCase()} integration is disabled`);
  if (!resolved.configured) throw errors.conflict(`${source.toUpperCase()} is not configured: ${resolved.missing.join(', ')}`);
  if (source === 'otx' && !resolved.secrets.apiKey) {
    throw errors.conflict(
      'OTX pulse sync requires an OTX API key (OTX_API_KEY). Unauthenticated public indicator lookup is available for alert context, but /pulses/subscribed requires a key.',
    );
  }

  const executionId = randomId('wf');
  await WorkflowExecution.create({
    executionId,
    provider: 'babushka',
    workflowKey: `intel-sync:${source}`,
    trigger: 'manual',
    status: 'running',
    startedAt: new Date(),
    input: { source, maxPages: options.maxPages },
    requestedBy: options.triggeredBy?.userId,
  });

  let stats: UpsertStats = { created: 0, updated: 0, skipped: 0 };
  const onIndicators = async (batch: NormalizedIndicator[]) => {
    const result = await upsertIndicators(batch);
    stats = {
      created: stats.created + result.created,
      updated: stats.updated + result.updated,
      skipped: stats.skipped + result.skipped,
    };
  };

  try {
    let result: IntelSyncResult;
    if (source === 'otx') {
      const client = new OtxClient(resolved);
      const modifiedSince = typeof resolved.cursor.modifiedSince === 'string' ? new Date(resolved.cursor.modifiedSince) : undefined;
      const overlap = modifiedSince ? new Date(modifiedSince.getTime() - 5 * 60 * 1000) : undefined;
      result = await client.fetchPulses({
        modifiedSince: overlap,
        limit: typeof resolved.settings.pageSize === 'number' ? resolved.settings.pageSize : 50,
        maxPages: options.maxPages ?? 20,
        onIndicators,
      });
    } else {
      const client = new TaxiiClient(resolved);
      const addedAfter = typeof resolved.cursor.addedAfter === 'string' ? new Date(resolved.cursor.addedAfter) : undefined;
      result = await client.fetchObjects({
        addedAfter,
        maxPages: options.maxPages ?? 20,
        onIndicators,
      });
    }

    const cursor =
      source === 'otx'
        ? result.cursor
        : { addedAfter: new Date().toISOString() };
    await Integration.updateOne(
      { key: source },
      {
        $set: {
          cursor,
          'status.state': result.errors.length > 0 ? 'sync_delayed' : 'connected',
          'status.message': result.errors.length > 0 ? `Partial sync: ${result.errors.slice(0, 2).join('; ')}` : 'Sync completed',
          'status.lastCheckedAt': new Date(),
          'status.lastSuccessAt': new Date(),
        },
      },
    );
    await WorkflowExecution.updateOne(
      { executionId },
      {
        $set: {
          status: result.errors.length > 0 ? 'failed' : 'succeeded',
          output: { ...result, ...stats },
          finishedAt: new Date(),
          durationMs: result.durationMs,
          error: result.errors.length > 0 ? result.errors.join('; ').slice(0, 1000) : undefined,
        },
      },
    );
    await recordAudit({
      action: `intel.sync.${source}`,
      actor: options.triggeredBy?.userId
        ? { type: 'user', userId: options.triggeredBy.userId, email: options.triggeredBy.email, role: options.triggeredBy.role as never }
        : { type: 'system', label: 'scheduler' },
      outcome: result.errors.length > 0 ? 'failure' : 'success',
      details: { ...result, ...stats },
    });
    if (result.errors.length > 0) {
      logger.warn({ source, errors: result.errors }, 'intel sync completed with errors');
    }
    return { ...result, ...stats };
  } catch (err) {
    await recordIntegrationError(source, (err as Error).message);
    await WorkflowExecution.updateOne(
      { executionId },
      { $set: { status: 'failed', error: (err as Error).message.slice(0, 1000), finishedAt: new Date() } },
    );
    await recordAudit({
      action: `intel.sync.${source}`,
      actor: { type: 'system', label: 'scheduler' },
      outcome: 'failure',
      details: { error: (err as Error).message },
    });
    throw err;
  }
}

export async function intelStats(): Promise<Record<string, unknown>> {
  const now = new Date();
  const [total, active, expired, byType, topTags, lastSync] = await Promise.all([
    ThreatIndicator.countDocuments({}),
    ThreatIndicator.countDocuments({ active: true }),
    ThreatIndicator.countDocuments({ active: true, expiresAt: { $lt: now } }),
    ThreatIndicator.aggregate([{ $group: { _id: '$type', count: { $sum: 1 } } }, { $sort: { count: -1 } }]),
    ThreatIndicator.aggregate([
      { $unwind: '$tags' },
      { $group: { _id: '$tags', count: { $sum: 1 } } },
      { $sort: { count: -1 } },
      { $limit: 15 },
    ]),
    Promise.all([resolveIntegration('otx'), resolveIntegration('taxii')]),
  ]);
  return {
    total,
    active,
    expired,
    byType: byType.map((entry) => ({ type: entry._id, count: entry.count })),
    topTags: topTags.map((entry) => ({ tag: entry._id, count: entry.count })),
    sources: [
      { key: 'otx', status: lastSync[0].status, enabled: lastSync[0].enabled, configured: lastSync[0].configured },
      { key: 'taxii', status: lastSync[1].status, enabled: lastSync[1].enabled, configured: lastSync[1].configured },
    ],
  };
}

export { isPrivateIp };
