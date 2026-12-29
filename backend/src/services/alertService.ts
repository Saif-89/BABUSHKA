import { Alert, Incident, WebhookEvent, type AlertDoc, type Severity } from '../models/alerts';
import { Asset } from '../models/assets';
import { WorkflowExecution } from '../models/platform';
import { errors } from '../core/errors';
import { logger } from '../core/logger';
import { randomId } from '../core/ids';
import { sha256Hex } from '../core/crypto';
import { clampObjectDepth, redactDeep, truncate } from '../utils/redact';
import type { Observable } from '../utils/network';
import { normalizeEvent, type AlertSource, type NormalizedAlert } from './normalizer';
import { externalOtxLookup, lookupObservables, recordIndicatorMatch } from './intelService';
import { resolveIntegration, recordIntegrationError } from '../integrations/service';
import { ShuffleClient, TracecatClient } from '../integrations/orchestrators';
import { TheHiveClient, severityToHive, theHiveDataType } from '../integrations/thehive';
import { WazuhClient } from '../integrations/wazuh';
import { WazuhIndexerClient } from '../integrations/wazuhIndexer';
import { shouldTriggerShuffle, responsePolicyFor } from './responsePolicy';
import { recordAudit } from './auditService';

const SEVERITY_RANK: Record<Severity, number> = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface IngestContext {
  sourceIp?: string;
  userAgent?: string;
  signatureVerified: boolean;
  isTest?: boolean;
}

export interface IngestResult {
  alertId?: string;
  eventId?: string;
  duplicate: boolean;
  status: string;
  message: string;
}

function boundedRaw(payload: unknown): unknown {
  const redacted = redactDeep(clampObjectDepth(payload as Record<string, unknown>));
  const serialized = JSON.stringify(redacted);
  if (serialized && serialized.length > 262144) {
    return { truncated: true, bytes: serialized.length, note: 'Raw payload exceeded 256 KiB; only extracted evidence is retained.' };
  }
  return redacted;
}

export async function ingestAlert(
  source: AlertSource,
  payload: unknown,
  context: IngestContext,
): Promise<IngestResult> {
  const receivedAt = new Date();
  let normalized: NormalizedAlert;
  try {
    normalized = normalizeEvent(source, payload, { isTest: context.isTest, receivedAt });
  } catch (err) {
    await WebhookEvent.create({
      key: `rejected:${source}:${receivedAt.toISOString()}:${Math.random().toString(36).slice(2, 8)}`,
      source,
      status: 'rejected',
      error: (err as Error).message.slice(0, 500),
      sourceIp: context.sourceIp,
      signatureVerified: context.signatureVerified,
      payloadHash: sha256Hex(JSON.stringify(payload ?? null)).slice(0, 64),
    }).catch(() => undefined);
    throw err;
  }

  if (context.isTest && !context.signatureVerified) {
    // Test events still require the ingestion secret; never allow anonymous test data.
    throw errors.unauthorized('Test events require a verified webhook signature');
  }

  const existingAlert = await Alert.findOne({ eventId: normalized.eventId }).lean();
  if (existingAlert) {
    await WebhookEvent.findOneAndUpdate(
      { key: normalized.eventId },
      { $setOnInsert: { key: normalized.eventId, source, status: 'duplicate', alertId: existingAlert._id, sourceIp: context.sourceIp } },
      { upsert: true },
    );
    return {
      alertId: String(existingAlert._id),
      eventId: normalized.eventId,
      duplicate: true,
      status: existingAlert.status,
      message: 'Event already ingested; idempotency key matched',
    };
  }

  const alert = await Alert.create({
    eventId: normalized.eventId,
    source: normalized.source,
    sourceEventId: normalized.sourceEventId,
    eventType: normalized.eventType,
    severity: normalized.severity,
    level: normalized.level,
    timestamp: normalized.timestamp,
    rule: normalized.rule,
    asset: normalized.asset,
    observables: normalized.observables,
    evidence: normalized.evidence,
    rawReference: normalized.rawReference,
    raw: boundedRaw(payload),
    status: 'queued',
    ingestion: {
      receivedAt,
      sourceIp: context.sourceIp,
      signatureVerified: context.signatureVerified,
      idempotencyKey: normalized.eventId,
      userAgent: context.userAgent?.slice(0, 400),
    },
    isTest: normalized.isTest,
    tags: normalized.tags,
  });

  await WebhookEvent.findOneAndUpdate(
    { key: normalized.eventId },
    {
      $setOnInsert: {
        key: normalized.eventId,
        source,
        status: 'accepted',
        alertId: alert._id,
        sourceIp: context.sourceIp,
        signatureVerified: context.signatureVerified,
        payloadHash: sha256Hex(JSON.stringify(payload ?? null)).slice(0, 64),
      },
    },
    { upsert: true },
  );

  // Link to an existing asset when the agent is known, or when a network
  // sensor only reports the destination IP (Suricata on srv-db01).
  const linkedAsset = normalized.asset.assetId
    ? await Asset.findOne({ assetId: normalized.asset.assetId }).lean()
    : normalized.asset.ip
      ? await Asset.findOne({ ip: normalized.asset.ip }).lean()
      : null;
  if (linkedAsset) {
    await Alert.updateOne(
      { _id: alert._id },
      {
        $set: {
          asset: {
            ...normalized.asset,
            assetId: linkedAsset.assetId,
            agentId: normalized.asset.agentId ?? linkedAsset.agent?.id,
            hostname: linkedAsset.hostname,
            ip: linkedAsset.ip ?? normalized.asset.ip,
          },
        },
      },
    );
  }

  await recordAudit({
    action: 'alerts.ingested',
    actor: { type: 'webhook', label: source },
    resource: { type: 'alert', id: String(alert._id), name: normalized.eventId },
    outcome: 'success',
    ip: context.sourceIp,
    details: {
      source,
      eventType: normalized.eventType,
      severity: normalized.severity,
      ruleId: normalized.rule.id,
      isTest: normalized.isTest,
      signatureVerified: context.signatureVerified,
    },
  });

  return {
    alertId: String(alert._id),
    eventId: normalized.eventId,
    duplicate: false,
    status: alert.status,
    message: 'Event accepted and queued for enrichment',
  };
}

function dedupeKeyFor(alert: NormalizedAlert): string {
  const srcIp = alert.observables.find((observable) => observable.field === 'data.srcip')?.value ?? '';
  const bucket = alert.timestamp.toISOString().slice(0, 10);
  return sha256Hex(
    [alert.source, alert.eventType, alert.rule.id ?? '', alert.asset.agentId ?? alert.asset.hostname ?? '', srcIp, bucket].join('|'),
  ).slice(0, 32);
}

async function findOrCreateIncident(alertDoc: AlertDoc, normalized: NormalizedAlert): Promise<{ incidentId: string; created: boolean }> {
  const baseKey = dedupeKeyFor(normalized);
  // The timeline/observables arrays are typed as subdocuments by Mongoose's
  // inferred schema type; plain objects are valid at runtime.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let incident: any = await Incident.findOne({ dedupeKey: baseKey });
  if (incident && ['resolved', 'closed'].includes(incident.status)) {
    // Release the unique key so a new incident can be opened without losing history.
    incident.dedupeKey = `${baseKey}:closed:${new Date().toISOString()}`;
    await incident.save();
    incident = null;
  }
  if (incident) {
    incident.alerts = [...(incident.alerts ?? []), alertDoc._id];
    incident.observables = [...(incident.observables ?? []), ...normalized.observables].filter(
      (observable, index, array) => array.findIndex((entry) => entry.type === observable.type && entry.value === observable.value) === index,
    );
    incident.timeline = [
      ...(incident.timeline ?? []),
      {
        at: new Date(),
        actor: 'babushka',
        type: 'alert_linked',
        message: `Additional alert ${normalized.eventId} linked (${normalized.severity})`,
      },
    ];
    if (SEVERITY_RANK[normalized.severity] > SEVERITY_RANK[incident.severity as Severity]) {
      incident.severity = normalized.severity;
    }
    await incident.save();
    return { incidentId: String(incident._id), created: false };
  }

  const assetDoc = normalized.asset.assetId ? await Asset.findOne({ assetId: normalized.asset.assetId }).lean() : null;
  incident = await Incident.create({
    dedupeKey: baseKey,
    title: truncate(`[${normalized.source}] ${normalized.rule.description ?? 'Security alert'} on ${normalized.asset.hostname ?? 'unknown host'}`, 280),
    description: [
      `Rule ${normalized.rule.id ?? 'unknown'}: ${normalized.rule.description ?? ''}`,
      normalized.rule.mitre.ids.length > 0 ? `MITRE: ${normalized.rule.mitre.ids.join(', ')}` : '',
      normalized.observables.length > 0 ? `Observables: ${normalized.observables.map((entry) => `${entry.type}=${entry.value}`).join(', ')}` : '',
    ]
      .filter(Boolean)
      .join('\n'),
    severity: normalized.severity,
    status: 'open',
    source: 'reactive',
    alerts: [alertDoc._id],
    assets: assetDoc ? [assetDoc._id] : [],
    observables: normalized.observables,
    tags: normalized.tags.slice(0, 10),
    isTest: normalized.isTest,
    timeline: [
      {
        at: new Date(),
        actor: 'babushka',
        type: 'incident_created',
        message: `Created from ${normalized.source} event ${normalized.eventId}`,
      },
    ],
  });
  return { incidentId: String(incident._id), created: true };
}

async function createTheHiveCase(incidentId: string): Promise<void> {
  const resolved = await resolveIntegration('thehive');
  if (!resolved.enabled || !resolved.configured) {
    await Incident.updateOne(
      { _id: incidentId },
      {
        $set: {
          'thehive.lastError': resolved.enabled ? `Not configured: ${resolved.missing.join(', ')}` : 'TheHive integration disabled',
        },
      },
    );
    return;
  }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = await Incident.findById(incidentId);
  if (!incident) return;
  try {
    const client = new TheHiveClient(resolved);
    const created = await client.createCase({
      title: incident.title,
      description: incident.description ?? '',
      severity: severityToHive(incident.severity),
      tags: ['babushka', ...(incident.tags ?? [])],
      observables: (incident.observables ?? []).slice(0, 50).map((observable: { type: string; value: string }) => ({
        dataType: theHiveDataType(observable.type),
        data: observable.value,
        message: `Observed in Babushka incident ${String(incident._id)}`,
      })),
      tasks: [
        { title: 'Validate alert and collect evidence', group: 'triage', flag: true },
        { title: 'Assess threat intelligence matches', group: 'triage' },
        { title: 'Decide and verify response', group: 'response' },
      ],
    });
    incident.thehive = {
      caseId: created.caseId,
      caseNumber: created.caseNumber,
      status: 'open',
      lastSyncAt: new Date(),
      url: created.url,
    };
    incident.timeline = [
      ...(incident.timeline ?? []),
      { at: new Date(), actor: 'babushka', type: 'thehive_case_created', message: `TheHive case ${created.caseNumber ?? created.caseId} created` },
    ];
    await incident.save();
  } catch (err) {
    logger.warn({ err, incidentId }, 'thehive case creation failed');
    await recordIntegrationError('thehive', (err as Error).message);
    await Incident.updateOne(
      { _id: incidentId },
      {
        $set: { 'thehive.lastError': (err as Error).message.slice(0, 500) },
        $push: { timeline: { at: new Date(), actor: 'babushka', type: 'thehive_error', message: (err as Error).message.slice(0, 500) } },
      },
    );
  }
}

interface SoarResult {
  provider: 'tracecat' | 'shuffle' | 'none';
  status: string;
  error?: string;
  executionId?: string;
}

async function triggerTracecat(
  alertDoc: AlertDoc,
  normalized: NormalizedAlert,
  policy: ReturnType<typeof responsePolicyFor>,
): Promise<SoarResult> {
  const resolved = await resolveIntegration('tracecat');
  const client = new TracecatClient(resolved);
  const executionId = randomId('wf');
  const idempotencyKey = `alert:${normalized.eventId}:triage:${executionId}`;
  const startedAt = new Date();
  const payload = {
    execution_id: executionId,
    event_id: normalized.eventId,
    source: normalized.source,
    event_type: normalized.eventType,
    severity: normalized.severity,
    timestamp: normalized.timestamp.toISOString(),
    asset: normalized.asset,
    rule: normalized.rule,
    observables: normalized.observables,
    evidence: normalized.evidence,
    policy: {
      workflow: policy.workflowKey,
      require_approval_for_containment: policy.requireApprovalForContainment,
      allowed_actions: policy.allowedActions,
    },
  };
  await WorkflowExecution.create({
    executionId,
    provider: 'tracecat',
    workflowKey: policy.workflowKey,
    trigger: 'alert',
    status: 'running',
    idempotencyKey,
    relatedType: 'alert',
    relatedId: String(alertDoc._id),
    startedAt,
    input: payload,
  });
  try {
    const result = await client.triggerAlertWorkflow(payload, idempotencyKey, policy.workflowKey);
    await WorkflowExecution.updateOne({ executionId }, { $set: { providerExecutionId: result.providerExecutionId } });
    // The committed Tracecat workflow PATCHes this row to `succeeded` with its triage output.
    // Only mark the queued hand-off as pending_callback if the callback has not already arrived.
    await WorkflowExecution.updateOne(
      { executionId, status: { $in: ['running', 'pending_callback'] } },
      {
        $set: {
          status: 'pending_callback',
          output: { accepted: result.response },
          finishedAt: new Date(),
          durationMs: Date.now() - startedAt.getTime(),
        },
      },
    );
    return { provider: 'tracecat', status: 'triggered', executionId };
  } catch (err) {
    await recordIntegrationError('tracecat', (err as Error).message);
    await WorkflowExecution.updateOne(
      { executionId },
      { $set: { status: 'failed', error: (err as Error).message.slice(0, 1000), finishedAt: new Date() } },
    );
    return { provider: 'tracecat', status: 'failed', error: (err as Error).message, executionId };
  }
}

async function triggerShuffle(
  alertDoc: AlertDoc,
  normalized: NormalizedAlert,
  policy: ReturnType<typeof responsePolicyFor>,
): Promise<SoarResult> {
  const resolved = await resolveIntegration('shuffle');
  if (!resolved.enabled) return { provider: 'shuffle', status: 'disabled' };
  if (!resolved.configured) {
    return { provider: 'shuffle', status: 'configuration_incomplete', error: resolved.missing.join(', ') };
  }
  const client = new ShuffleClient(resolved);
  if (!client.canTrigger()) {
    return { provider: 'shuffle', status: 'configuration_incomplete', error: 'No Shuffle webhook URL configured' };
  }
  const executionId = randomId('wf');
  const workflowKey = 'babushka-alert-prevention';
  const idempotencyKey = `alert:${normalized.eventId}:prevention:${executionId}`;
  const startedAt = new Date();
  await WorkflowExecution.create({
    executionId,
    provider: 'shuffle',
    workflowKey,
    trigger: 'alert',
    status: 'running',
    idempotencyKey,
    relatedType: 'alert_prevention',
    relatedId: String(alertDoc._id),
    startedAt,
    input: {
      execution_id: executionId,
      event_id: normalized.eventId,
      source: normalized.source,
      event_type: normalized.eventType,
      severity: normalized.severity,
      observables: normalized.observables,
      asset: normalized.asset,
      rule: normalized.rule,
      requires_approval: policy.requireApprovalForContainment,
    },
  });
  try {
    const result = await client.trigger(
      {
        event_id: normalized.eventId,
        source: normalized.source,
        event_type: normalized.eventType,
        severity: normalized.severity,
        timestamp: normalized.timestamp.toISOString(),
        asset: normalized.asset,
        rule: normalized.rule,
        observables: normalized.observables,
        evidence: normalized.evidence,
        policy: {
          workflow: policy.workflowKey,
          require_approval_for_containment: policy.requireApprovalForContainment,
          allowed_actions: policy.allowedActions,
        },
      },
      idempotencyKey,
      workflowKey,
      executionId,
    );
    await WorkflowExecution.updateOne(
      { executionId },
      {
        $set: {
          status: 'pending_callback',
          providerExecutionId: result.providerExecutionId,
          output: result.response,
          finishedAt: new Date(),
          durationMs: Date.now() - startedAt.getTime(),
        },
      },
    );
    return { provider: 'shuffle', status: 'triggered', executionId };
  } catch (err) {
    await recordIntegrationError('shuffle', (err as Error).message);
    await WorkflowExecution.updateOne(
      { executionId },
      { $set: { status: 'failed', error: (err as Error).message.slice(0, 1000), finishedAt: new Date() } },
    );
    return { provider: 'shuffle', status: 'failed', error: (err as Error).message, executionId };
  }
}

interface SoarDispatch {
  /** Primary provider recorded on the alert workflow badge. */
  primary: SoarResult;
  tracecat?: SoarResult;
  shuffle?: SoarResult;
}

/**
 * Reactive SOAR dispatch. Qualifying alerts are evaluated by the Shuffle
 * prevention workflow (which opens a Decision Desk item through the
 * service-token prevention check) AND by the committed Tracecat alert-triage
 * workflow when both are configured. Neither provider may approve or execute
 * containment: every response action still requires a human approver.
 */
async function triggerSoar(alertDoc: AlertDoc, normalized: NormalizedAlert): Promise<SoarDispatch> {
  const policy = responsePolicyFor(normalized);
  if (!policy.triggerSoar) return { primary: { provider: 'none', status: 'skipped' } };

  let tracecatResult: SoarResult | undefined;
  const tracecat = await resolveIntegration('tracecat');
  const tracecatClient = new TracecatClient(tracecat);
  if (tracecat.enabled && tracecat.configured && tracecatClient.alertWebhookConfigured()) {
    tracecatResult = await triggerTracecat(alertDoc, normalized, policy);
  }

  let shuffleResult: SoarResult | undefined;
  const shuffle = await resolveIntegration('shuffle');
  if (shuffle.enabled) {
    shuffleResult = await triggerShuffle(alertDoc, normalized, policy);
  }

  const primary = tracecatResult ?? shuffleResult ?? { provider: 'none' as const, status: 'skipped' };
  return { primary, tracecat: tracecatResult, shuffle: shuffleResult };
}

export async function processAlert(alertId: string): Promise<void> {
  const locked = await Alert.findOneAndUpdate(
    { _id: alertId, status: { $in: ['queued', 'received'] } },
    {
      $set: { status: 'processing' },
      $inc: { 'processing.attempts': 1 },
      $currentDate: { 'processing.lockedAt': true } as never,
    },
    { new: true },
  );
  if (!locked) return;

  const errorsList: string[] = [];
  try {
    // Deserialize the normalized fields that processAlert needs without re-normalizing.
    const alertDoc = locked;
    const normalized: NormalizedAlert = {
      eventId: alertDoc.eventId,
      source: alertDoc.source as AlertSource,
      sourceEventId: alertDoc.sourceEventId ?? undefined,
      eventType: alertDoc.eventType,
      severity: alertDoc.severity,
      level: alertDoc.level ?? undefined,
      timestamp: alertDoc.timestamp,
      rule: {
        id: alertDoc.rule?.id ?? undefined,
        description: alertDoc.rule?.description ?? undefined,
        groups: alertDoc.rule?.groups ?? [],
        mitre: {
          ids: alertDoc.rule?.mitre?.ids ?? [],
          tactics: alertDoc.rule?.mitre?.tactics ?? [],
          techniques: alertDoc.rule?.mitre?.techniques ?? [],
        },
      },
      asset: {
        assetId: alertDoc.asset?.assetId ?? undefined,
        agentId: alertDoc.asset?.agentId ?? undefined,
        hostname: alertDoc.asset?.hostname ?? undefined,
        ip: alertDoc.asset?.ip ?? undefined,
      },
      observables: (alertDoc.observables ?? []) as Observable[],
      evidence: (alertDoc.evidence ?? {}) as Record<string, unknown>,
      rawReference: alertDoc.rawReference ?? undefined,
      tags: alertDoc.tags ?? [],
      isTest: alertDoc.isTest,
    };

    let matches: Awaited<ReturnType<typeof lookupObservables>> = [];
    try {
      matches = await lookupObservables(normalized.observables);
      await recordIndicatorMatch(matches.map((match) => match.indicatorId));
    } catch (err) {
      errorsList.push(`Local intelligence lookup failed: ${(err as Error).message}`);
    }

    let externalChecks: Awaited<ReturnType<typeof externalOtxLookup>>['checks'] = [];
    const external = await externalOtxLookup(normalized.observables).catch((err) => ({
      checks: [],
      errors: [(err as Error).message],
    }));
    externalChecks = external.checks;
    errorsList.push(...external.errors.filter((entry) => !/not configured/i.test(entry)));

    await Alert.updateOne(
      { _id: alertDoc._id },
      {
        $set: {
          enrichment: {
            checkedAt: new Date(),
            matches: matches.map((match) => ({
              indicatorId: match.indicatorId,
              type: match.type,
              value: match.value,
              source: match.sources.map((source) => source.source).join(',') || 'unknown',
              confidence: match.confidence,
              expired: match.expired,
              tags: match.tags,
            })),
            externalChecks,
            errors: errorsList.slice(0, 10),
          },
        },
      },
    );

    const incident = await findOrCreateIncident(alertDoc, normalized);
    await Alert.updateOne({ _id: alertDoc._id }, { $set: { incidentId: incident.incidentId } });
    if (incident.created) await createTheHiveCase(incident.incidentId);

    const dispatch = await triggerSoar(alertDoc, normalized);
    const soar = dispatch.primary;
    for (const result of [dispatch.tracecat, dispatch.shuffle]) {
      if (result?.error) {
        const label = result.provider === 'tracecat' ? 'Tracecat' : result.provider === 'shuffle' ? 'Shuffle' : 'SOAR';
        errorsList.push(`${label}: ${result.error}`);
      }
    }
    // Record the dispatch first, then set the initial status only if a fast
    // provider callback has not already moved the workflow to a terminal state.
    await Alert.updateOne(
      { _id: alertDoc._id },
      {
        $set: {
          'workflow.provider': soar.provider,
          'workflow.executionId': soar.executionId,
          'workflow.triggeredAt': new Date(),
          ...(dispatch.shuffle
            ? {
                'workflow.shuffleExecutionId': dispatch.shuffle.executionId,
                'workflow.shuffleStatus': dispatch.shuffle.status,
                'workflow.shuffleError': dispatch.shuffle.error?.slice(0, 500),
              }
            : {}),
        },
      },
    );
    await Alert.updateOne(
      { _id: alertDoc._id, 'workflow.status': { $nin: ['succeeded', 'failed', 'skipped'] } },
      {
        $set: {
          'workflow.status': soar.status,
          'workflow.error': soar.error?.slice(0, 500),
        },
      },
    );

    const finalStatus = errorsList.length > 0 ? 'processed_with_errors' : 'processed';
    await Alert.updateOne(
      { _id: alertDoc._id },
      {
        $set: {
          status: finalStatus,
          'processing.lastError': errorsList.length > 0 ? errorsList.join('; ').slice(0, 1000) : undefined,
          'processing.completedAt': new Date(),
        },
        $unset: { 'processing.lockedAt': 1 },
      },
    );
    await recordAudit({
      action: 'alerts.processed',
      actor: { type: 'system', label: 'alert-worker' },
      resource: { type: 'alert', id: String(alertDoc._id), name: normalized.eventId },
      outcome: errorsList.length > 0 ? 'failure' : 'success',
      details: {
        severity: normalized.severity,
        intelMatches: matches.length,
        externalChecks: externalChecks.length,
        incidentCreated: incident.created,
        soar: {
          provider: soar.provider,
          status: soar.status,
          executionId: soar.executionId,
          tracecat: dispatch.tracecat ? { status: dispatch.tracecat.status, executionId: dispatch.tracecat.executionId } : undefined,
          shuffle: dispatch.shuffle ? { status: dispatch.shuffle.status, executionId: dispatch.shuffle.executionId } : undefined,
        },
        errors: errorsList,
      },
    });
  } catch (err) {
    logger.error({ err, alertId }, 'alert processing failed');
    await Alert.updateOne(
      { _id: alertId },
      {
        $set: {
          status: 'failed',
          'processing.lastError': (err as Error).message.slice(0, 1000),
          'processing.completedAt': new Date(),
        },
        $unset: { 'processing.lockedAt': 1 },
      },
    );
    await recordAudit({
      action: 'alerts.processing_failed',
      actor: { type: 'system', label: 'alert-worker' },
      resource: { type: 'alert', id: alertId },
      outcome: 'failure',
      details: { error: (err as Error).message },
    });
  }
}

export async function runAlertWorker(limit = 5): Promise<number> {
  const candidates = await Alert.find({ status: { $in: ['queued', 'received'] } })
    .sort({ timestamp: 1 })
    .limit(limit)
    .select('_id')
    .lean();
  for (const candidate of candidates) {
    await processAlert(String(candidate._id));
  }
  return candidates.length;
}

export async function retryAlert(alertId: string): Promise<void> {
  const alert = await Alert.findById(alertId);
  if (!alert) throw errors.notFound('Alert not found');
  if (alert.status === 'processing') throw errors.conflict('Alert is currently being processed');
  alert.status = 'queued';
  alert.processing = {
    ...(alert.processing ?? { attempts: 0 }),
    lastError: undefined,
    completedAt: undefined,
    lockedAt: undefined,
    lockedBy: undefined,
  } as typeof alert.processing;
  await alert.save();
  // Clear the previous workflow outcome so the retry records a fresh dispatch.
  // Without this a terminal `failed` workflow from the first attempt would block
  // the status update on the new attempt (the dispatch guard only overwrites a
  // non-terminal workflow) and keep the stale provider error on the alert.
  await Alert.updateOne({ _id: alertId }, { $unset: { workflow: 1 } });
  await recordAudit({
    action: 'alerts.retry_requested',
    actor: { type: 'user' },
    resource: { type: 'alert', id: alertId, name: alert.eventId },
    outcome: 'success',
  });
}

// ---------------------------------------------------------- Response actions

// Wazuh 4.14 only accepts command names present in the manager's etc/shared/ar.conf, and the
// name embeds the timeout from the matching <active-response> block. These timed firewall-drop
// profiles are registered in wazuh/manager/etc/ossec.conf (dummy rules_id 999999 so they never
// fire automatically from alerts).
const ALLOWED_ACTIVE_RESPONSE_COMMANDS = [
  'firewall-drop600',
  'firewall-drop1800',
  'firewall-drop3600',
  'firewall-drop21600',
  'firewall-drop86400',
];

export async function requestResponseAction(
  incidentId: string,
  input: { type: 'wazuh_active_response' | 'shuffle_webhook'; action?: string; target?: string; parameters?: Record<string, unknown> },
  requestedBy: { userId: string; email: string; role: string },
): Promise<{ actionId: string }> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = await Incident.findById(incidentId);
  if (!incident) throw errors.notFound('Incident not found');
  if (['resolved', 'closed'].includes(incident.status)) throw errors.conflict('Incident is closed');
  const actionId = randomId('act');
  incident.responseActions = [
    ...(incident.responseActions ?? []),
    {
      actionId,
      type: input.type,
      target: input.target,
      parameters: input.parameters ?? {},
      requestedBy: requestedBy.userId as never,
      policy: 'manual-request',
      status: 'pending_approval',
      requestedAt: new Date(),
      verification: { status: 'pending', method: 'not_started' },
    },
  ];
  incident.timeline = [
    ...(incident.timeline ?? []),
    { at: new Date(), actor: requestedBy.email, type: 'response_requested', message: `${input.type} requested for ${input.target ?? 'incident'}` },
  ];
  await incident.save();
  await recordAudit({
    action: 'incidents.response_requested',
    actor: { type: 'user', userId: requestedBy.userId, email: requestedBy.email, role: requestedBy.role as never },
    resource: { type: 'incident', id: incidentId },
    outcome: 'success',
    details: { actionId, ...input },
  });
  return { actionId };
}

export async function decideResponseAction(
  incidentId: string,
  actionId: string,
  decision: 'approve' | 'reject',
  actor: { userId: string; email: string; role: string },
  comment?: string,
): Promise<void> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = await Incident.findById(incidentId);
  if (!incident) throw errors.notFound('Incident not found');
  const action = (incident.responseActions ?? []).find((entry: { actionId: string }) => entry.actionId === actionId);
  if (!action) throw errors.notFound('Response action not found');
  if (action.status !== 'pending_approval') throw errors.conflict(`Action is ${action.status}`);
  if (decision === 'approve' && action.requestedBy && String(action.requestedBy) === actor.userId) {
    await recordAudit({
      action: 'incidents.response_approval_denied',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'incident', id: incidentId },
      outcome: 'denied',
      details: { actionId, reason: 'requester_cannot_approve_own_action' },
    });
    throw errors.forbidden('Requester cannot approve their own response action; an independent approver is required');
  }
  if (decision === 'approve') {
    action.status = 'approved';
    action.approval = { approvedBy: actor.userId as never, approvedAt: new Date(), comment };
  } else {
    action.status = 'rejected';
    action.approval = { comment };
  }
  incident.timeline = [
    ...(incident.timeline ?? []),
    { at: new Date(), actor: actor.email, type: `response_${decision}`, message: comment ?? `${decision} ${actionId}` },
  ];
  await incident.save();
  await recordAudit({
    action: `incidents.response_${decision}`,
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'incident', id: incidentId },
    outcome: 'success',
    details: { actionId, comment },
  });
}

export async function executeResponseAction(
  incidentId: string,
  actionId: string,
  actor: { userId: string; email: string; role: string },
): Promise<{ status: string; error?: string; execution?: Record<string, unknown> }> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = await Incident.findById(incidentId);
  if (!incident) throw errors.notFound('Incident not found');
  const action = (incident.responseActions ?? []).find((entry: { actionId: string }) => entry.actionId === actionId);
  if (!action) throw errors.notFound('Response action not found');
  if (action.status !== 'approved') throw errors.conflict(`Action must be approved first (current: ${action.status})`);
  action.status = 'executing';
  await incident.save();
  const started = Date.now();
  try {
    if (action.type === 'wazuh_active_response') {
      const resolved = await resolveIntegration('wazuh');
      if (!resolved.enabled || !resolved.configured) throw new Error('Wazuh is not configured');
      const command = String(action.parameters?.command ?? '');
      if (!ALLOWED_ACTIVE_RESPONSE_COMMANDS.includes(command)) throw new Error(`Command "${command}" is not allowlisted`);
      const agentId = String(action.parameters?.agentId ?? '');
      if (!agentId) throw new Error('agentId is required');
      const args = Array.isArray(action.parameters?.arguments) ? action.parameters.arguments.map(String).slice(0, 5) : [];
      const asset = await Asset.findOne({ 'agent.id': agentId }).lean();
      if (!asset) throw new Error('Target agent is not a known asset');
      const client = new WazuhClient(resolved);
      const result = await client.runActiveResponse(command, [agentId], args);
      action.execution = { adapter: 'wazuh-active-response', result, durationMs: Date.now() - started };
      action.status = 'executed';
      action.executedAt = new Date();
      action.verification = { status: 'pending', method: 'telemetry_check' };
    } else if (action.type === 'shuffle_webhook') {
      const resolved = await resolveIntegration('shuffle');
      if (!resolved.enabled || !resolved.configured) throw new Error('Shuffle is not configured');
      const client = new ShuffleClient(resolved);
      const result = await client.trigger(
        { action: 'manual_response', incident_id: incidentId, parameters: action.parameters ?? {} },
        `response:${incidentId}:${actionId}`,
        String(action.parameters?.workflow ?? 'babushka-response'),
      );
      action.execution = { adapter: 'shuffle', result: result.response, durationMs: Date.now() - started };
      action.status = 'executed';
      action.executedAt = new Date();
      action.verification = { status: 'pending', method: 'workflow_callback' };
    } else {
      throw new Error(`Unsupported response action type: ${action.type}`);
    }
    incident.timeline = [
      ...(incident.timeline ?? []),
      { at: new Date(), actor: actor.email, type: 'response_executed', message: `${action.type} executed for ${action.target ?? action.parameters?.agentId ?? 'target'}` },
    ];
    await incident.save();
    await recordAudit({
      action: 'incidents.response_executed',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'incident', id: incidentId },
      outcome: 'success',
      details: { actionId, type: action.type, durationMs: Date.now() - started },
    });
    return { status: action.status, execution: action.execution as Record<string, unknown> };
  } catch (err) {
    action.status = 'failed';
    action.execution = { error: (err as Error).message, durationMs: Date.now() - started } as never;
    incident.timeline = [
      ...(incident.timeline ?? []),
      { at: new Date(), actor: actor.email, type: 'response_failed', message: (err as Error).message.slice(0, 500) },
    ];
    await incident.save();
    await recordAudit({
      action: 'incidents.response_execution_failed',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'incident', id: incidentId },
      outcome: 'failure',
      details: { actionId, error: (err as Error).message },
    });
    throw err;
  }
}

export async function verifyResponseAction(
  incidentId: string,
  actionId: string,
  actor: { userId: string; email: string; role: string },
): Promise<Record<string, unknown>> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = await Incident.findById(incidentId);
  if (!incident) throw errors.notFound('Incident not found');
  const action = (incident.responseActions ?? []).find((entry: { actionId: string }) => entry.actionId === actionId);
  if (!action) throw errors.notFound('Response action not found');
  if (action.status !== 'executed') throw errors.conflict('Only executed actions can be verified');

  const executedAt = action.executedAt ?? new Date();
  const targetIp =
    action.type === 'wazuh_active_response'
      ? (Array.isArray(action.parameters?.arguments) ? String(action.parameters.arguments[0] ?? '') : '')
      : '';

  if (action.type === 'wazuh_active_response' && targetIp) {
    const wazuh = await resolveIntegration('wazuh');
    const indexerCtx = { settings: wazuh.settings, secrets: wazuh.secrets };
    const indexer = new WazuhIndexerClient(indexerCtx);
    if (!indexer.isConfigured()) {
      action.verification = {
        status: 'inconclusive',
        method: 'wazuh_indexer_telemetry',
        checkedAt: new Date(),
        details: { reason: 'Wazuh indexer is not configured; telemetry verification unavailable' },
      };
      await incident.save();
      return action.verification as Record<string, unknown>;
    }
    try {
      const search = await indexer.search('wazuh-alerts-*', {
        size: 1,
        sort: [{ '@timestamp': { order: 'desc' } }],
        query: {
          bool: {
            filter: [
              { term: { 'data.srcip': targetIp } },
              { range: { '@timestamp': { gte: executedAt.toISOString() } } },
            ],
          },
        },
      });
      const result = {
        status: search.total === 0 ? 'verified' : 'failed',
        method: 'wazuh_indexer_telemetry',
        checkedAt: new Date(),
        details: {
          targetIp,
          since: executedAt.toISOString(),
          subsequentEvents: search.total,
          caveat:
            search.total === 0
              ? 'No subsequent alerts from this source were observed in the search window. This is supporting evidence, not proof of containment.'
              : 'Alerts from this source continued after the action; containment may not have taken effect.',
        },
      };
      action.verification = result as never;
      incident.timeline = [
        ...(incident.timeline ?? []),
        {
          at: new Date(),
          actor: actor.email,
          type: 'response_verified',
          message: `Verification ${result.status}: ${search.total} subsequent event(s) from ${targetIp}`,
        },
      ];
      await incident.save();
      await recordAudit({
        action: 'incidents.response_verified',
        actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
        resource: { type: 'incident', id: incidentId },
        outcome: result.status === 'verified' ? 'success' : 'failure',
        details: { actionId, targetIp, subsequentEvents: search.total, status: result.status },
      });
      return result;
    } catch (err) {
      action.verification = {
        status: 'inconclusive',
        method: 'wazuh_indexer_telemetry',
        checkedAt: new Date(),
        details: { error: (err as Error).message },
      };
      await incident.save();
      return action.verification as Record<string, unknown>;
    }
  }

  action.verification = {
    status: 'inconclusive',
    method: action.verification?.method ?? 'manual',
    checkedAt: new Date(),
    details: { reason: 'No automatic verification method is available for this action; attach workflow callback evidence.' },
  };
  await incident.save();
  return action.verification as Record<string, unknown>;
}

export async function verifyPendingResponseActions(): Promise<number> {
  const cutoff = new Date(Date.now() - 60 * 1000);
  const incidents = await Incident.find({
    responseActions: { $elemMatch: { status: 'executed', 'verification.status': 'pending' } },
  }).limit(20);
  let checked = 0;
  for (const incident of incidents) {
    for (const action of incident.responseActions ?? []) {
      if (action.status !== 'executed' || action.verification?.status !== 'pending') continue;
      if (action.executedAt && action.executedAt > cutoff) continue;
      try {
        await verifyResponseAction(String(incident._id), action.actionId, { userId: 'system', email: 'system', role: 'system' });
        checked += 1;
      } catch (err) {
        logger.warn({ err, incident: String(incident._id) }, 'automatic response verification failed');
      }
    }
  }
  return checked;
}

export { SEVERITY_RANK };
