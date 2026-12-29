import net from 'node:net';
import { Decision } from '../models/decisions';
import { Alert, Incident } from '../models/alerts';
import { Asset } from '../models/assets';
import { WorkflowExecution } from '../models/platform';
import { errors } from '../core/errors';
import { logger } from '../core/logger';
import { randomId } from '../core/ids';
import type { Observable, ObservableType } from '../utils/network';
import { lookupObservables, externalOtxLookup } from './intelService';
import { resolveIntegration, recordIntegrationError } from '../integrations/service';
import { TheHiveClient, severityToHive, theHiveDataType } from '../integrations/thehive';
import { CortexClient } from '../integrations/cortex';
import { DfirClient } from '../integrations/dfir';
import {
  decideResponseAction,
  executeResponseAction,
  requestResponseAction,
  verifyResponseAction,
} from './alertService';
import { recordAudit } from './auditService';
import { SEVERITY_RANK } from './alertService';
import type { Severity } from '../models/alerts';

export interface Actor {
  userId: string;
  email: string;
  role: string;
}

// Registered in wazuh/manager/etc/ossec.conf as <active-response> blocks with a dummy rules_id
// (never matched by alerts). Wazuh's ar.conf names timed commands "<command><timeout>".
export const WAZUH_FIREWALL_DROP_PROFILES = [
  { seconds: 600, command: 'firewall-drop600' },
  { seconds: 1800, command: 'firewall-drop1800' },
  { seconds: 3600, command: 'firewall-drop3600' },
  { seconds: 21600, command: 'firewall-drop21600' },
  { seconds: 86400, command: 'firewall-drop86400' },
] as const;

type Json = Record<string, unknown>;

function asRecord(value: unknown): Json {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
}

// Shuffle serialises object variables as JSON strings when they are embedded
// in a string parameter (the http app body), so accept both object and JSON
// string forms of the event. Never throw on malformed input: the caller
// treats an unparseable event as an unknown event rather than a 500.
function eventRecord(value: unknown): Json {
  let current = value;
  for (let depth = 0; depth < 3 && typeof current === 'string'; depth += 1) {
    try {
      current = JSON.parse(current);
    } catch {
      return {};
    }
  }
  return asRecord(current);
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function observablesFromPayload(event: Json): Array<{ type: string; value: string; field?: string }> {
  const raw = Array.isArray(event.observables) ? event.observables : [];
  const result: Array<{ type: string; value: string; field?: string }> = [];
  for (const entry of raw) {
    const item = asRecord(entry);
    if (str(item.value) && str(item.type)) {
      result.push({ type: String(item.type), value: String(item.value), field: str(item.field) });
    }
  }
  return result;
}

function normalizeSeverity(value: unknown): Severity {
  const candidate = String(value ?? '').toLowerCase();
  return candidate === 'critical' || candidate === 'high' || candidate === 'medium' || candidate === 'low' || candidate === 'informational'
    ? (candidate as Severity)
    : 'medium';
}

interface TriageInput {
  eventId?: string;
  source?: string;
  eventType?: string;
  severity?: string;
  rule?: { id?: string; description?: string };
  observables?: Array<{ type: string; value: string; field?: string }>;
  asset?: { agentId?: string; hostname?: string; ip?: string; assetId?: string };
  isTest?: boolean;
}

function checksFor(decision: { srcIp?: string | null; targetAgentId?: string | null; isTest?: boolean | null }, alert: Json | null): Array<{ key: string; label: string; passed: boolean; detail: string }> {
  const ingestion = asRecord(alert?.ingestion);
  const enrichment = asRecord(alert?.enrichment);
  const matches = Array.isArray(enrichment.matches) ? enrichment.matches : [];
  const externalChecks = Array.isArray(enrichment.externalChecks) ? enrichment.externalChecks : [];
  const externalHits = externalChecks.filter((check) => /malicious|pulse|match|found|known/i.test(String(asRecord(check).summary ?? '')));
  const severity = normalizeSeverity(alert?.severity ?? 'medium');
  return [
    {
      key: 'signature',
      label: 'Ingestion signature verified',
      passed: ingestion.signatureVerified === true,
      detail: ingestion.signatureVerified === true ? 'Signed sensor/collector delivery' : 'No verified signature recorded on the alert',
    },
    {
      key: 'severity',
      label: 'Severity at or above response threshold (medium)',
      passed: SEVERITY_RANK[severity] >= SEVERITY_RANK.medium,
      detail: `Severity: ${severity}`,
    },
    {
      key: 'indicator',
      label: 'Indicator matched in local threat intelligence',
      passed: matches.length > 0,
      detail: matches.length > 0 ? `${matches.length} indicator match(es)` : 'No local indicator match',
    },
    {
      key: 'external',
      label: 'External reputation lookup returned a hit',
      passed: externalHits.length > 0,
      detail:
        externalChecks.length === 0
          ? 'No external lookup recorded'
          : externalHits.length > 0
            ? `${externalHits.length} external hit(s)`
            : `${externalChecks.length} lookup(s), no malicious verdict`,
    },
    {
      key: 'source_ip',
      label: 'Source IP identified',
      passed: Boolean(decision.srcIp),
      detail: decision.srcIp ? `Source IP: ${decision.srcIp}` : 'No source IP observable found in the event',
    },
    {
      key: 'target_agent',
      label: 'Target host has a Wazuh agent for firewall-drop',
      passed: Boolean(decision.targetAgentId),
      detail: decision.targetAgentId ? `Agent ${decision.targetAgentId}` : 'No managed agent matched the target host',
    },
    {
      key: 'human_approval',
      label: 'Containment requires human approval (policy)',
      passed: true,
      detail: 'Prevention workflow never blocks automatically; a human must request, approve and execute separately',
    },
    {
      key: 'test_event',
      label: 'Event is not a synthetic test fixture',
      passed: decision.isTest !== true,
      detail: decision.isTest === true ? 'Synthetic test alert (isTest=true)' : 'Observed production/lab event',
    },
  ];
}

function recommendedFor(srcIp: string | undefined, targetAgentId: string | undefined): string[] {
  const actions = ['investigate', 'write_report'];
  if (srcIp && targetAgentId) actions.unshift('block_ip');
  return actions;
}

/**
 * Called by the Shuffle prevention workflow (service-token route). Idempotent on
 * eventId so a webhook retry cannot create a second decision for the same alert.
 */
export async function createDecisionFromEvent(
  payload: unknown,
  meta: { executionId?: string; provider?: string } = {},
): Promise<{ decision: Record<string, unknown>; duplicate: boolean }> {
  const body = asRecord(payload);
  const event = eventRecord(body.event ?? body);
  const eventId = str(event.event_id) ?? str(body.event_id);
  const alert = eventId ? ((await Alert.findOne({ eventId }).lean()) as Json | null) : null;
  const observables = observablesFromPayload(event);
  const rule = asRecord(event.rule);
  const asset = asRecord(event.asset);
  let srcIp =
    observables.find((entry) => entry.field === 'data.srcip')?.value ??
    observables.find((entry) => entry.field === 'src_ip')?.value ??
    observables.find((entry) => entry.type === 'ipv4')?.value;
  // Suricata stores the sensor source first; for Wazuh events srcip is explicit.
  const alertObs = Array.isArray(alert?.observables) ? (alert?.observables as Array<Json>) : [];
  if (!srcIp) {
    srcIp =
      alertObs.find((entry) => entry.field === 'data.srcip')?.value as string | undefined ??
      alertObs.find((entry) => entry.field === 'src_ip')?.value as string | undefined;
  }
  const targetIp = str(asset.ip) ?? str(event.target_ip);
  const targetHostname = str(asset.hostname);

  let targetAgentId = str(asset.agentId);
  let resolvedHostname = targetHostname;
  let resolvedTargetIp = targetIp;
  if ((!targetAgentId || !resolvedHostname) && (targetIp || targetHostname)) {
    const assetDoc = await Asset.findOne(
      targetIp ? { $or: [{ ip: targetIp }, ...(targetHostname ? [{ hostname: targetHostname }] : [])] } : { hostname: targetHostname },
    ).lean();
    if (assetDoc) {
      targetAgentId = targetAgentId ?? assetDoc.agent?.id ?? undefined;
      resolvedHostname = resolvedHostname ?? assetDoc.hostname;
      resolvedTargetIp = resolvedTargetIp ?? assetDoc.ip ?? undefined;
    }
  }

  const existing = eventId
    ? await Decision.findOne({ eventId }).sort({ createdAt: -1 })
    : null;
  if (existing) {
    if (meta.executionId && !existing.workflowExecutionId) {
      existing.workflowExecutionId = meta.executionId;
      existing.workflowProvider = meta.provider ?? 'shuffle';
      await existing.save();
    }
    return { decision: existing.toObject() as unknown as Record<string, unknown>, duplicate: true };
  }

  const decisionId = randomId('dec');
  const source = str(event.source) ?? str(alert?.source) ?? 'unknown';
  const eventType = str(event.event_type) ?? str(alert?.eventType) ?? 'unknown';
  const severity = normalizeSeverity(event.severity ?? alert?.severity);
  const ruleId = str(rule.id) ?? str(asRecord(alert?.rule).id);
  const ruleDescription = str(rule.description) ?? str(asRecord(alert?.rule).description) ?? 'Security event';
  const hostname = resolvedHostname ?? 'unknown host';
  const isTest = event.is_test === true || (typeof event.isTest === 'boolean' && event.isTest) || alert?.isTest === true;
  const alertId = alert?._id;
  const incidentId = alert?.incidentId;
  const checks = checksFor({ srcIp, targetAgentId, isTest }, alert);
  const effectiveObservables = observables.length > 0 ? observables : alertObs.map((entry) => ({ type: String(entry.type), value: String(entry.value), field: str(entry.field) }));

  const doc = await Decision.create({
    decisionId,
    title: `[${source}] ${ruleDescription} on ${hostname}`.slice(0, 300),
    summary: [
      `Event ${eventId ?? 'unknown'} (${eventType}) rated ${severity}.`,
      srcIp ? `Source ${srcIp} targeting ${hostname}${resolvedTargetIp ? ` (${resolvedTargetIp})` : ''}.` : `Target ${hostname}.`,
      'Queued for a human decision by the Shuffle prevention workflow. No containment has been executed.',
    ].join(' '),
    severity,
    status: 'pending',
    source: meta.provider ?? 'shuffle',
    alertId,
    incidentId,
    eventId,
    eventType,
    rule: { id: ruleId, description: ruleDescription },
    srcIp,
    targetIp: resolvedTargetIp,
    targetAgentId,
    targetHostname: hostname,
    observables: effectiveObservables,
    isTest,
    checks,
    recommendedActions: recommendedFor(srcIp, targetAgentId),
    workflowExecutionId: meta.executionId,
    workflowProvider: meta.provider ?? 'shuffle',
    workflowStatus: 'running',
    timeline: [
      {
        at: new Date(),
        actor: 'shuffle-prevention',
        type: 'decision_created',
        message: 'Shuffle prevention workflow evaluated the event and opened a decision item',
        data: { checksPassed: checks.filter((check) => check.passed).length, checksTotal: checks.length },
      },
    ],
  });

  if (alertId) await Alert.updateOne({ _id: alertId }, { $set: { decisionId: doc._id } });
  if (incidentId) {
    await Incident.updateOne(
      { _id: incidentId },
      {
        $set: { decisionId: doc._id },
        $push: {
          timeline: {
            at: new Date(),
            actor: 'shuffle-prevention',
            type: 'decision_created',
            message: `Decision ${decisionId} opened for human triage`,
          },
        },
      },
    );
  }
  await recordAudit({
    action: 'decisions.created',
    actor: { type: 'service', label: 'shuffle-prevention' },
    resource: { type: 'decision', id: decisionId, name: eventId },
    outcome: 'success',
    details: { severity, eventType, srcIp, targetAgentId, checksPassed: checks.filter((check) => check.passed).length, checksTotal: checks.length },
  });
  return { decision: doc.toObject() as unknown as Record<string, unknown>, duplicate: false };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function loadDecision(decisionId: string): Promise<any> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const decision: any = await Decision.findOne({ decisionId });
  if (!decision) throw errors.notFound('Decision not found');
  return decision;
}

function decisionObservables(decision: Json): Observable[] {
  const raw = Array.isArray(decision.observables) ? (decision.observables as Array<Json>) : [];
  const result: Observable[] = [];
  for (const entry of raw) {
    const type = String(entry.type ?? '');
    if (!['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5', 'email', 'cve'].includes(type)) continue;
    result.push({ type: type as ObservableType, value: String(entry.value), field: str(entry.field) });
  }
  if (result.length === 0 && str(decision.srcIp)) result.push({ type: 'ipv4', value: String(decision.srcIp), field: 'src_ip' });
  return result;
}

function pushStep(investigation: { steps: Array<Record<string, unknown>> }, step: string, status: 'ok' | 'partial' | 'failed' | 'skipped', detail: string): void {
  investigation.steps = [...(investigation.steps ?? []), { at: new Date(), step, status, detail: detail.slice(0, 1500) }];
}

async function investigateCortex(srcIp: string | undefined): Promise<{ status: string; analyzers: Array<Record<string, unknown>>; detail: string }> {
  if (!srcIp) return { status: 'skipped', analyzers: [], detail: 'No source IP to analyze' };
  const resolved = await resolveIntegration('cortex');
  if (!resolved.enabled || !resolved.configured) return { status: 'skipped', analyzers: [], detail: 'Cortex is not enabled/configured' };
  const client = new CortexClient(resolved);
  const analyzers = (await client.listAnalyzers()).filter((analyzer) => analyzer.dataTypes.includes('ip'));
  const preferred = analyzers.filter((analyzer) => /ip-api|dshield/i.test(analyzer.name));
  const chosen = (preferred.length > 0 ? preferred : analyzers).slice(0, 2);
  if (chosen.length === 0) return { status: 'skipped', analyzers: [], detail: 'No enabled Cortex analyzer accepts IP observables' };
  const results = await Promise.all(
    chosen.map(async (analyzer) => {
      try {
        const job = await client.runAnalyzer(
          analyzer.id,
          { data: srcIp, dataType: 'ip', tlp: 2, message: `Babushka decision investigation` },
          { intervalMs: 2000, timeoutMs: 24000 },
        );
        const report = asRecord(job.report);
        const summaryBlock = asRecord(report.summary);
        const taxonomies = Array.isArray(summaryBlock.taxonomies) ? (summaryBlock.taxonomies as Json[]) : [];
        const taxonomyText = taxonomies
          .map((entry) => {
            const item = asRecord(entry);
            return [item.namespace, item.predicate].filter(Boolean).join(' ') + `: ${String(item.value ?? '')}`;
          })
          .filter((line) => line.trim().length > 0)
          .join('; ');
        const summary = taxonomyText || str(report.summary) || (Object.keys(asRecord(report.full)).length > 0 ? JSON.stringify(report.full) : '');
        return {
          analyzerId: analyzer.id,
          name: analyzer.name,
          jobId: job.jobId,
          status: job.status,
          level: str(asRecord(taxonomies[0]).level),
          summary: summary.slice(0, 1500),
          reportKeys: Object.keys(report).slice(0, 12),
        };
      } catch (err) {
        return { analyzerId: analyzer.id, name: analyzer.name, status: 'Error', error: (err as Error).message.slice(0, 500) };
      }
    }),
  );
  const finished = results.filter((result) => result.status === 'Success').length;
  return {
    status: finished > 0 ? 'ok' : 'failed',
    analyzers: results,
    detail: `${finished}/${results.length} Cortex analyzer job(s) completed for ${srcIp}`,
  };
}

async function investigateTheHive(decision: Json, actor: Actor): Promise<{ status: string; caseId?: string; caseNumber?: number; url?: string; detail: string }> {
  const resolved = await resolveIntegration('thehive');
  if (!resolved.enabled || !resolved.configured) return { status: 'skipped', detail: 'TheHive is not enabled/configured' };
  const client = new TheHiveClient(resolved);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = decision.incidentId ? await Incident.findById(String(decision.incidentId)) : null;
  const observables = (Array.isArray(decision.observables) ? (decision.observables as Array<Json>) : []).slice(0, 30).map((entry) => ({
    dataType: theHiveDataType(String(entry.type)),
    data: String(entry.value),
    message: `Observed in Babushka decision ${String(decision.decisionId)}`,
  }));
  const tasks = [
    { title: 'Validate alert and preserve evidence', group: 'triage', flag: true },
    { title: 'Review threat intelligence and Cortex analyzer reports', group: 'triage' },
    { title: 'Decide and verify containment response', group: 'response' },
  ];
  const note = `Babushka decision ${String(decision.decisionId)} (${String(decision.severity)}): ${String(decision.title)}. Investigation started by ${actor.email}.`;
  if (incident?.thehive?.caseId) {
    const reviewTask = await client.addTask(String(incident.thehive.caseId), {
      title: `Decision ${String(decision.decisionId)}: review evidence and propose next step`,
      description: `Linked from Babushka decision ${String(decision.decisionId)} by ${actor.email}`,
      group: 'response',
      flag: true,
    });
    await client.addComment(String(incident.thehive.caseId), note, reviewTask.taskId);
    incident.thehive.lastSyncAt = new Date();
    incident.timeline = [...(incident.timeline ?? []), { at: new Date(), actor: actor.email, type: 'thehive_synced', message: `Decision ${String(decision.decisionId)} added to TheHive case ${incident.thehive.caseNumber ?? incident.thehive.caseId}` }];
    await incident.save();
    return {
      status: 'ok',
      caseId: String(incident.thehive.caseId),
      caseNumber: incident.thehive.caseNumber,
      url: incident.thehive.url,
      detail: `Existing TheHive case ${incident.thehive.caseNumber ?? incident.thehive.caseId} updated with note and task`,
    };
  }
  const created = await client.createCase({
    title: String(decision.title),
    description: `${String(decision.summary ?? '')}\n\n${note}`,
    severity: severityToHive(String(decision.severity)),
    tags: ['babushka', 'decision', String(decision.decisionId), ...(decision.isTest ? ['test'] : [])],
    observables,
    tasks,
  });
  if (incident) {
    incident.thehive = { caseId: created.caseId, caseNumber: created.caseNumber, status: 'open', lastSyncAt: new Date(), url: created.url };
    incident.timeline = [...(incident.timeline ?? []), { at: new Date(), actor: actor.email, type: 'thehive_case_created', message: `TheHive case ${created.caseNumber ?? created.caseId} created during investigation` }];
    await incident.save();
  }
  return {
    status: 'ok',
    caseId: created.caseId,
    caseNumber: created.caseNumber,
    url: created.url,
    detail: `TheHive case ${created.caseNumber ?? created.caseId} created with ${tasks.length} tasks`,
  };
}

async function investigateDfir(decision: Json): Promise<{ status: string; clientId?: string; hostname?: string; collections: Array<Record<string, unknown>>; detail: string }> {
  const hostname = str(decision.targetHostname);
  if (!hostname) return { status: 'skipped', collections: [], detail: 'No target hostname to match against Velociraptor clients' };
  const resolved = await resolveIntegration('dfir');
  if (!resolved.enabled || !resolved.configured) return { status: 'skipped', collections: [], detail: 'Velociraptor DFIR integration is not enabled/configured' };
  const client = new DfirClient(resolved);
  const clients = await client.listClients();
  const needle = hostname.toLowerCase();
  const targetIp = str(decision.targetIp);
  // A hostname can have several historical enrolments (for example after an agent
  // rebuild), so prefer the client that checked in most recently.
  const matches = clients
    .filter((entry) => `${entry.hostname} ${entry.fqdn}`.toLowerCase().includes(needle) || (targetIp && (entry.ip === targetIp || entry.ip.startsWith(`${targetIp}:`))))
    .sort((a, b) => String(b.lastSeenAt ?? '').localeCompare(String(a.lastSeenAt ?? '')));
  const match = matches[0];
  if (!match) {
    return { status: 'skipped', collections: [], detail: `No Velociraptor client matched ${hostname} (${clients.length} client(s) enrolled)` };
  }
  const artifacts = match.system.toLowerCase().includes('linux') ? ['Generic.Client.Info', 'Linux.Sys.Pslist'] : ['Generic.Client.Info'];
  const collections: Array<Record<string, unknown>> = [];
  for (const artifact of artifacts) {
    try {
      const result = await client.collect({
        clientId: match.id,
        artifact,
        waitMs: 15000,
        reason: `Babushka decision ${String(decision.decisionId)} investigation`,
        requestedBy: 'babushka-investigation',
      });
      let collection = result.collection;
      let rows = result.results;
      let rowCount = result.rowCount;
      // The wrapper's initial wait is short; keep polling the reconciled
      // collection for a further 30 s so a flow that finishes just after the
      // first window still records its rows in the investigation.
      const deadline = Date.now() + 30000;
      while (String(collection.state ?? '').toUpperCase() !== 'FINISHED' && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 3000));
        try {
          const refreshed = await client.collectionResults(collection.id);
          collection = refreshed.collection;
          rows = refreshed.rows;
          rowCount = refreshed.rowCount;
        } catch {
          break;
        }
      }
      collections.push({
        id: collection.id,
        artifact,
        flowId: collection.flowId,
        state: collection.state,
        rowCount,
        sample: Array.isArray(rows) ? rows.slice(0, 3) : null,
      });
    } catch (err) {
      collections.push({ artifact, error: (err as Error).message.slice(0, 500) });
    }
  }
  // Only a FINISHED flow counts as completed. A flow that is still RUNNING when the
  // wait window closes is reported as queued with no rows, never as collected.
  const finished = collections.filter((entry) => !entry.error && String(entry.state ?? '').toUpperCase() === 'FINISHED');
  const pending = collections.filter((entry) => !entry.error && String(entry.state ?? '').toUpperCase() !== 'FINISHED');
  const failed = collections.filter((entry) => entry.error);
  const base = `${finished.length}/${collections.length} Velociraptor collection(s) completed on ${match.hostname} (${match.id})`;
  if (finished.length === collections.length && collections.length > 0) {
    return { status: 'ok', clientId: match.id, hostname: match.hostname, collections, detail: base };
  }
  const stateNames = [...new Set(pending.map((entry) => String(entry.state ?? 'UNKNOWN').toUpperCase()))].join('/') || 'not completed';
  const extras: string[] = [];
  if (pending.length > 0) extras.push(`${pending.length} still ${stateNames} with 0 rows (client last seen ${match.lastSeenAt ?? 'never'})`);
  if (failed.length > 0) extras.push(`${failed.length} request(s) failed: ${failed.map((entry) => String(entry.error)).join('; ').slice(0, 300)}`);
  const status = finished.length > 0 ? 'partial' : 'failed';
  return { status, clientId: match.id, hostname: match.hostname, collections, detail: `${base}; ${extras.join('; ')}` };
}

export async function startInvestigation(decisionId: string, actor: Actor): Promise<Record<string, unknown>> {
  const decision = await loadDecision(decisionId);
  if (decision.investigation?.status === 'running') throw errors.conflict('Investigation is already running');
  // Re-running the investigation on a decision that already has a containment
  // workflow must not erase where that workflow stands (requested/approved/
  // blocked/failed/dismissed). Only decisions still in triage move to investigating.
  const containmentStatuses = ['block_requested', 'block_approved', 'block_executing', 'block_executed', 'blocked', 'block_failed', 'dismissed', 'closed'];
  if (!decision.responseActionId && !containmentStatuses.includes(String(decision.status))) decision.status = 'investigating';
  decision.chosenAction = decision.chosenAction ?? 'investigate';
  decision.decidedBy = actor.userId;
  decision.decidedAt = new Date();
  decision.investigation = { status: 'running', startedAt: new Date(), steps: [] };
  decision.timeline = [
    ...(decision.timeline ?? []),
    { at: new Date(), actor: actor.email, type: 'investigation_started', message: 'Investigation started: threat intel, TheHive case, Cortex analyzers and Velociraptor DFIR collection' },
  ];
  await decision.save();

  const obs = decisionObservables(decision.toObject() as Json);
  const investigation = decision.investigation as { status: string; steps: Array<Record<string, unknown>>; [key: string]: unknown };
  let anyOk = false;

  try {
    try {
      const matches = await lookupObservables(obs);
      const external = await externalOtxLookup(obs).catch((err) => ({ checks: [], errors: [(err as Error).message] }));
      investigation.intel = {
        checkedAt: new Date(),
        localMatches: matches,
        externalChecks: external.checks,
        errors: external.errors.filter((entry) => !/not configured/i.test(entry)),
      };
      pushStep(investigation, 'Threat intelligence enrichment', 'ok', `${matches.length} local match(es), ${external.checks.length} external lookup(s)`);
      anyOk = true;
    } catch (err) {
      investigation.intel = { checkedAt: new Date(), localMatches: [], externalChecks: [], errors: [(err as Error).message] };
      pushStep(investigation, 'Threat intelligence enrichment', 'failed', (err as Error).message);
    }

    try {
      const thehive = await investigateTheHive(decision.toObject() as Json, actor);
      investigation.thehive = { ...thehive, checkedAt: new Date() };
      pushStep(investigation, 'TheHive case management', thehive.status === 'ok' ? 'ok' : thehive.status === 'skipped' ? 'skipped' : 'failed', thehive.detail);
      if (thehive.status === 'ok') anyOk = true;
    } catch (err) {
      investigation.thehive = { status: 'failed', error: (err as Error).message, checkedAt: new Date() };
      pushStep(investigation, 'TheHive case management', 'failed', (err as Error).message);
      await recordIntegrationError('thehive', (err as Error).message);
    }

    const [cortex, dfir] = await Promise.all([
      investigateCortex(str(decision.srcIp)).catch((err) => ({ status: 'failed', analyzers: [], detail: (err as Error).message })),
      investigateDfir(decision.toObject() as Json).catch((err) => ({ status: 'failed', collections: [], detail: (err as Error).message })),
    ]);
    investigation.cortex = { ...cortex, checkedAt: new Date() };
    pushStep(investigation, 'Cortex observable analysis', cortex.status === 'ok' ? 'ok' : cortex.status === 'skipped' ? 'skipped' : 'failed', cortex.detail);
    if (cortex.status === 'ok') anyOk = true;
    investigation.dfir = { ...dfir, checkedAt: new Date() };
    pushStep(
      investigation,
      'Velociraptor DFIR collection',
      dfir.status === 'ok' ? 'ok' : dfir.status === 'partial' ? 'partial' : dfir.status === 'skipped' ? 'skipped' : 'failed',
      dfir.detail,
    );
    if (dfir.status === 'ok' || dfir.status === 'partial') anyOk = true;

    investigation.status = anyOk ? 'completed' : 'failed';
    investigation.completedAt = new Date();
    decision.timeline = [
      ...(decision.timeline ?? []),
      {
        at: new Date(),
        actor: actor.email,
        type: 'investigation_completed',
        message: `Investigation ${investigation.status}: ${investigation.steps.filter((step) => step.status === 'ok').length}/${investigation.steps.length} steps succeeded`,
      },
    ];
    decision.markModified('investigation');
    await decision.save();
    await recordAudit({
      action: 'decisions.investigated',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'decision', id: decisionId },
      outcome: anyOk ? 'success' : 'failure',
      details: { steps: investigation.steps.map((step) => ({ step: step.step, status: step.status })) },
    });
    return decision.toObject() as unknown as Record<string, unknown>;
  } catch (err) {
    investigation.status = 'failed';
    investigation.error = (err as Error).message;
    investigation.completedAt = new Date();
    decision.markModified('investigation');
    await decision.save();
    throw err;
  }
}

export async function requestBlockForDecision(
  decisionId: string,
  actor: Actor,
  options: { durationSeconds?: number } = {},
): Promise<{ actionId: string; status: string; message: string }> {
  const decision = await loadDecision(decisionId);
  if (decision.status === 'dismissed') throw errors.conflict('Decision was dismissed');
  if (decision.status === 'block_requested' || decision.status === 'block_approved' || decision.status === 'blocked') {
    throw errors.conflict(`A block is already in state ${decision.status}`);
  }
  if (['block_executing', 'block_executed'].includes(decision.status)) throw errors.conflict(`A block is already in state ${decision.status}`);
  const srcIp = str(decision.srcIp);
  if (!srcIp) throw errors.conflict('No source IP was extracted from this event; firewall-drop cannot be requested');
  if (net.isIP(srcIp) === 0) throw errors.conflict(`Source "${srcIp}" is not a valid IP address`);
  if (srcIp === '::1' || srcIp.startsWith('127.')) throw errors.conflict('Refusing to block a loopback address');
  if (decision.targetIp && srcIp === decision.targetIp) throw errors.conflict('Source IP equals the target host; refusing to block the target itself');

  let targetAgentId = str(decision.targetAgentId);
  if (!targetAgentId) {
    const asset = await Asset.findOne(
      decision.targetIp ? { $or: [{ ip: String(decision.targetIp) }, ...(decision.targetHostname ? [{ hostname: String(decision.targetHostname) }] : [])] } : { hostname: String(decision.targetHostname ?? '') },
    ).lean();
    if (asset?.agent?.id) {
      targetAgentId = asset.agent.id;
      decision.targetAgentId = targetAgentId;
      decision.targetHostname = decision.targetHostname ?? asset.hostname;
    }
  }
  if (!targetAgentId) throw errors.conflict('No Wazuh agent is known for the target host; cannot execute firewall-drop');
  if (!decision.incidentId) throw errors.conflict('Decision has no linked incident for the response-action approval record');
  const incident = await Incident.findById(decision.incidentId).select('status').lean();
  if (!incident) throw errors.conflict('Linked incident no longer exists');
  // Wazuh 4.14 resolves API active responses against etc/shared/ar.conf, where the command name
  // carries the timeout (e.g. firewall-drop600). Round the requested duration up to the nearest
  // configured profile so the agent schedules the matching timed delete.
  const requestedDuration = Math.min(Math.max(options.durationSeconds ?? 600, 60), 86400);
  const profile =
    WAZUH_FIREWALL_DROP_PROFILES.find((candidate) => candidate.seconds >= requestedDuration) ??
    WAZUH_FIREWALL_DROP_PROFILES[WAZUH_FIREWALL_DROP_PROFILES.length - 1];
  const duration = profile.seconds;
  const action = await requestResponseAction(
    String(decision.incidentId),
    {
      type: 'wazuh_active_response',
      action: 'firewall-drop',
      target: `${srcIp} on ${decision.targetHostname ?? decision.targetIp ?? 'target'}`,
      parameters: {
        command: profile.command,
        action: 'firewall-drop',
        agentId: targetAgentId,
        arguments: [srcIp],
        durationSeconds: duration,
        requestedDurationSeconds: requestedDuration,
        decisionId,
      },
    },
    actor,
  );
  decision.responseActionId = action.actionId;
  decision.status = 'block_requested';
  decision.chosenAction = 'block_ip';
  decision.decidedBy = actor.userId;
  decision.decidedAt = new Date();
  decision.timeline = [
    ...(decision.timeline ?? []),
    {
      at: new Date(),
      actor: actor.email,
      type: 'block_requested',
      message: `Requested Wazuh active response firewall-drop for ${srcIp} on agent ${targetAgentId} (${duration}s). Awaiting independent approval.`,
      data: { actionId: action.actionId, srcIp, targetAgentId, durationSeconds: duration },
    },
  ];
  await decision.save();
  await recordAudit({
    action: 'decisions.block_requested',
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'decision', id: decisionId },
    outcome: 'success',
    details: { actionId: action.actionId, srcIp, targetAgentId, durationSeconds: duration },
  });
  return { actionId: action.actionId, status: 'pending_approval', message: 'Block request recorded; an independent approver must approve it before execution.' };
}

export async function decideBlockForDecision(
  decisionId: string,
  decisionKind: 'approve' | 'reject',
  actor: Actor,
  comment?: string,
): Promise<Record<string, unknown>> {
  const decision = await loadDecision(decisionId);
  if (decision.status !== 'block_requested' || !decision.responseActionId || !decision.incidentId) {
    throw errors.conflict(`No block request is awaiting approval (current: ${decision.status})`);
  }
  await decideResponseAction(String(decision.incidentId), String(decision.responseActionId), decisionKind, actor, comment);
  decision.status = decisionKind === 'approve' ? 'block_approved' : 'pending';
  decision.timeline = [
    ...(decision.timeline ?? []),
    {
      at: new Date(),
      actor: actor.email,
      type: decisionKind === 'approve' ? 'block_approved' : 'block_rejected',
      message: comment ?? `${decisionKind === 'approve' ? 'Approved' : 'Rejected'} firewall-drop ${decision.responseActionId}`,
    },
  ];
  await decision.save();
  return { decisionId, decision: decisionKind, status: decision.status, actionId: decision.responseActionId };
}

export async function executeBlockForDecision(decisionId: string, actor: Actor): Promise<Record<string, unknown>> {
  const decision = await loadDecision(decisionId);
  if (decision.status !== 'block_approved' || !decision.responseActionId || !decision.incidentId) {
    throw errors.conflict(`Block must be requested and approved first (current: ${decision.status})`);
  }
  decision.status = 'block_executing';
  await decision.save();
  try {
    const result = await executeResponseAction(String(decision.incidentId), String(decision.responseActionId), actor);
    const verification = await verifyResponseAction(String(decision.incidentId), String(decision.responseActionId), actor);
    const verified = verification.status === 'verified';
    decision.status = verified ? 'blocked' : 'block_executed';
    decision.timeline = [
      ...(decision.timeline ?? []),
      {
        at: new Date(),
        actor: actor.email,
        type: 'block_executed',
        message: verified
          ? `firewall-drop executed and telemetry verification passed for ${decision.srcIp}`
          : `firewall-drop executed; verification is ${String(verification.status)} (pending follow-up)`,
        data: { actionId: decision.responseActionId, execution: result.execution, verification },
      },
    ];
    await decision.save();
    return { decisionId, status: decision.status, execution: result.execution, verification };
  } catch (err) {
    decision.status = 'block_failed';
    decision.timeline = [
      ...(decision.timeline ?? []),
      { at: new Date(), actor: actor.email, type: 'block_failed', message: (err as Error).message.slice(0, 500) },
    ];
    await decision.save();
    throw err;
  }
}

export async function verifyBlockForDecision(decisionId: string, actor: Actor): Promise<Record<string, unknown>> {
  const decision = await loadDecision(decisionId);
  if (!['block_executed', 'blocked'].includes(decision.status) || !decision.responseActionId || !decision.incidentId) {
    throw errors.conflict(`No executed block is awaiting verification (current: ${decision.status})`);
  }
  const verification = await verifyResponseAction(String(decision.incidentId), String(decision.responseActionId), actor);
  decision.status = verification.status === 'verified' ? 'blocked' : 'block_executed';
  decision.timeline = [
    ...(decision.timeline ?? []),
    { at: new Date(), actor: actor.email, type: 'block_verified', message: `Verification ${String(verification.status)}: ${String(asRecord(verification.details).subsequentEvents ?? 'n/a')} subsequent event(s) from ${decision.srcIp}` },
  ];
  await decision.save();
  return { decisionId, status: decision.status, verification };
}

export async function dismissDecision(decisionId: string, actor: Actor, reason: string): Promise<Record<string, unknown>> {
  const decision = await loadDecision(decisionId);
  if (['block_requested', 'block_approved', 'block_executing'].includes(decision.status)) {
    throw errors.conflict('A block request is in flight; reject it before dismissing the decision');
  }
  decision.status = 'dismissed';
  decision.chosenAction = 'dismiss';
  decision.decidedBy = actor.userId;
  decision.decidedAt = new Date();
  decision.dismissed = { reason, at: new Date(), by: actor.email };
  decision.timeline = [...(decision.timeline ?? []), { at: new Date(), actor: actor.email, type: 'decision_dismissed', message: reason }];
  await decision.save();
  return { decisionId, status: decision.status };
}

function mdEscape(value: unknown): string {
  return String(value ?? '—').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export async function generateDecisionReport(decisionId: string, actor: Actor): Promise<{ title: string; markdown: string; generatedAt: Date; version: number }> {
  const decision = await loadDecision(decisionId);
  const alert = decision.alertId ? ((await Alert.findById(decision.alertId).lean()) as Json | null) : null;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const incident: any = decision.incidentId ? await Incident.findById(decision.incidentId).lean() : null;
  const execution = decision.workflowExecutionId ? await WorkflowExecution.findOne({ executionId: decision.workflowExecutionId }).lean() : null;
  const responseAction = (incident?.responseActions ?? []).find((entry: { actionId: string }) => entry.actionId === decision.responseActionId);
  // Executed containment evidence outranks the triage/report label: a decision
  // whose response action executed and verified is reported as blocked, and one
  // whose verification is still pending as block_executed.
  const actionExecuted = Boolean(responseAction?.executedAt) || String(responseAction?.status ?? '') === 'executed';
  const actionVerified = String(asRecord(responseAction?.verification).status ?? '') === 'verified';
  if (actionExecuted && ['pending', 'investigating', 'report_ready', 'blocked', 'block_executed'].includes(String(decision.status))) {
    decision.status = actionVerified ? 'blocked' : 'block_executed';
  }
  const investigation = asRecord(decision.investigation);
  const checks = Array.isArray(decision.checks) ? (decision.checks as Array<Json>) : [];
  const observables = Array.isArray(decision.observables) ? (decision.observables as Array<Json>) : [];
  const timeline = Array.isArray(decision.timeline) ? (decision.timeline as Array<Json>) : [];
  const intel = asRecord(investigation.intel);
  const thehive = asRecord(investigation.thehive);
  const cortex = asRecord(investigation.cortex);
  const dfir = asRecord(investigation.dfir);
  const now = new Date();
  const version = Number(decision.report?.version ?? 0) + 1;
  const title = `Incident report — ${String(decision.title)}`.slice(0, 200);

  const lines: string[] = [];
  lines.push(`# ${title}`, '');
  lines.push(`> Generated by Babushka on ${now.toISOString()} by ${actor.email} (report v${version}). Every statement below is drawn from stored platform evidence; items that were skipped or failed are shown as such.`, '');
  lines.push('## 1. Case summary', '');
  lines.push('| Field | Value |', '| --- | --- |');
  lines.push(`| Decision | \`${mdEscape(decision.decisionId)}\` |`);
  lines.push(`| Status | ${mdEscape(decision.status)} |`);
  lines.push(`| Severity | ${mdEscape(decision.severity)} |`);
  lines.push(`| Event | ${mdEscape(decision.eventId)} |`);
  lines.push(`| Event type | ${mdEscape(decision.eventType)} |`);
  lines.push(`| Source sensor | ${mdEscape(decision.source === 'shuffle' ? 'Shuffle prevention workflow' : decision.source)} |`);
  lines.push(`| Rule | ${mdEscape(decision.rule?.id ?? '—')} — ${mdEscape(decision.rule?.description ?? '—')} |`);
  lines.push(`| Source IP | ${mdEscape(decision.srcIp ?? 'not identified')} |`);
  lines.push(`| Target host | ${mdEscape(decision.targetHostname ?? '—')}${decision.targetIp ? ` (${mdEscape(decision.targetIp)})` : ''} |`);
  lines.push(`| Target Wazuh agent | ${mdEscape(decision.targetAgentId ?? '—')} |`);
  lines.push(`| Synthetic test fixture | ${decision.isTest ? 'yes' : 'no'} |`);
  lines.push(`| Chosen action | ${mdEscape(decision.chosenAction ?? 'undecided')} |`, '');

  // The executive summary must reflect the state at report time. decision.summary is frozen when
  // the decision is created (it says "No containment has been executed"), so build a fresh
  // paragraph from the stored action, investigation and timeline evidence instead of reusing it.
  const summaryParts: string[] = [];
  summaryParts.push(
    `Event \`${String(decision.eventId)}\` (${String(decision.eventType)}) rated **${String(decision.severity)}**` +
      `${decision.srcIp ? `, source \`${String(decision.srcIp)}\`` : ''}` +
      `${decision.targetHostname ? `, target **${String(decision.targetHostname)}**${decision.targetIp ? ` (${String(decision.targetIp)})` : ''}` : ''}. ` +
      'It was queued for a human decision by the Shuffle prevention workflow; Babushka never blocks automatically.',
  );
  if (responseAction) {
    const params = asRecord(responseAction.parameters);
    const command = String(params.command ?? 'wazuh active response');
    const timeout = params.durationSeconds ?? (Array.isArray(params.arguments) ? params.arguments[1] : undefined);
    const actionTimeline = timeline.filter((entry) => ['block_requested', 'block_approved', 'block_executed', 'block_failed', 'block_verified'].includes(String(entry.type)));
    const latestOf = (type: string) => [...actionTimeline].reverse().find((entry) => entry.type === type);
    const requestedBy = latestOf('block_requested')?.actor;
    const approvedBy = latestOf('block_approved')?.actor;
    const executedBy = latestOf('block_executed')?.actor;
    const failed = latestOf('block_failed');
    const verification = asRecord(responseAction.verification);
    const verificationDetails = asRecord(verification.details);
    const executed = Boolean(responseAction.executedAt) || String(responseAction.status ?? '') === 'executed';
    const executedState = ['blocked', 'block_executed', 'report_ready', 'closed'].includes(String(decision.status));
    if (executed && executedState) {
      const verified = verification.status === 'verified';
      summaryParts.push(
        `**Containment ${verified ? 'was executed and verified' : 'was executed'}:** Wazuh active response \`${command}\`${timeout ? ` (timed action, ${String(timeout)} s timeout; Wazuh removes the firewall rule when the timeout expires)` : ''} on \`${String(responseAction.target ?? 'target')}\` ` +
          `was requested by ${String(requestedBy ?? 'unknown')}, approved by ${String(approvedBy ?? 'unknown')} and executed by ${String(executedBy ?? 'unknown')} at ${responseAction.executedAt ? new Date(String(responseAction.executedAt)).toISOString() : 'an unrecorded time'}. ` +
          (verified
            ? `Telemetry verification (${String(verification.checkedAt ?? 'unrecorded')}) observed ${String(verificationDetails.subsequentEvents ?? 0)} subsequent alert(s) from \`${String(verificationDetails.targetIp ?? decision.srcIp ?? 'the source')}\`. No subsequent alert is supporting evidence, not proof of containment.`
            : `Telemetry verification status is **${String(verification.status ?? 'unknown')}**${verification.details ? `: ${JSON.stringify(verification.details)}` : ''}.`) +
          (decision.status === 'block_executed' ? ' Follow-up verification is still pending.' : ''),
      );
    } else if (decision.status === 'block_requested') {
      summaryParts.push(`A Wazuh active response block (\`${command}\`) was requested by ${String(requestedBy ?? 'unknown')} and is awaiting an independent approver. No containment has been executed yet.`);
    } else if (decision.status === 'block_approved') {
      summaryParts.push(`A Wazuh active response block (\`${command}\`) was requested by ${String(requestedBy ?? 'unknown')} and approved by ${String(approvedBy ?? 'unknown')}; it is awaiting execution by an operator. No containment has been executed yet.`);
    } else if (decision.status === 'block_executing') {
      summaryParts.push(`Execution of Wazuh active response \`${command}\` is in progress. Verification has not completed.`);
    } else if (decision.status === 'block_failed') {
      summaryParts.push(`**Containment failed:** the most recent Wazuh active response attempt (\`${command}\`, requested by ${String(requestedBy ?? 'unknown')}) did not complete: ${String(responseAction.execution?.error ?? failed?.message ?? 'no error detail recorded')}`);
    } else {
      summaryParts.push(`Containment response action \`${String(responseAction.actionId)}\` (\`${command}\`) is recorded with status ${String(responseAction.status ?? 'unknown')}.`);
    }
  } else if (decision.status === 'dismissed') {
    summaryParts.push(`The decision was dismissed by ${String(decision.dismissed?.by ?? decision.decidedBy ?? 'unknown')}: ${String(decision.dismissed?.reason ?? 'no reason recorded')}. No containment was requested.`);
  } else {
    summaryParts.push('No containment has been requested or executed for this decision.');
  }
  if (investigation.status && investigation.status !== 'not_started') {
    const steps = Array.isArray(investigation.steps) ? (investigation.steps as Array<Json>) : [];
    const stepSummary = steps.map((step) => `${String(step.label ?? step.step)}: **${String(step.status)}**`).join('; ');
    summaryParts.push(`Investigation state: **${String(investigation.status)}**${stepSummary ? ` (${stepSummary})` : ''}. Failed or skipped checks are reported as such in section 6; no result was inferred for a failed source.`);
  }
  lines.push('## 2. Executive summary', '', summaryParts.join(' '), '');
  lines.push('## 3. Event evidence and observables', '');
  lines.push('| Type | Value | Field |', '| --- | --- | --- |');
  for (const observable of observables.length > 0 ? observables : [{ type: '—', value: '—', field: '—' }]) {
    lines.push(`| ${mdEscape(observable.type)} | \`${mdEscape(observable.value)}\` | ${mdEscape(observable.field ?? '—')} |`);
  }
  lines.push('');
  if (alert) {
    lines.push(`Alert status: **${mdEscape(alert.status)}**; ingested from **${mdEscape(alert.source)}**; timestamp ${mdEscape(alert.timestamp)}.`, '');
  }

  lines.push('## 4. Prevention workflow triage checks', '');
  lines.push('| Check | Result | Detail |', '| --- | --- | --- |');
  for (const check of checks) lines.push(`| ${mdEscape(check.label)} | ${check.passed ? 'PASS' : 'FAIL'} | ${mdEscape(check.detail)} |`);
  lines.push('');
  lines.push(`Recommended actions from policy: ${Array.isArray(decision.recommendedActions) ? decision.recommendedActions.join(', ') : '—'}.`, '');
  if (execution) {
    lines.push(`Shuffle / SOAR workflow execution: \`${mdEscape(execution.executionId)}\` — provider **${mdEscape(execution.provider)}**, status **${mdEscape(execution.status)}**${execution.providerExecutionId ? `, provider execution \`${mdEscape(execution.providerExecutionId)}\`` : ''}.`, '');
  }

  lines.push('## 5. Decision and response action', '');
  lines.push(`- Chosen action: **${mdEscape(decision.chosenAction ?? 'undecided')}**${decision.decidedAt ? ` (recorded ${mdEscape(new Date(String(decision.decidedAt)).toISOString())})` : ''}`);
  if (responseAction) {
    lines.push(`- Response action \`${mdEscape(responseAction.actionId)}\`: type **${mdEscape(responseAction.type)}**, target **${mdEscape(responseAction.target ?? '—')}**, status **${mdEscape(responseAction.status)}**`);
    lines.push(`- Parameters: \`${mdEscape(JSON.stringify(responseAction.parameters ?? {}))}\``);
    if (responseAction.approval?.approvedAt) lines.push(`- Approved at ${mdEscape(responseAction.approval.approvedAt)} ${responseAction.approval.comment ? `— ${mdEscape(responseAction.approval.comment)}` : ''}`);
    if (responseAction.executedAt) lines.push(`- Executed at ${mdEscape(responseAction.executedAt)}`);
    if (responseAction.execution?.error) lines.push(`- Execution error: ${mdEscape(responseAction.execution.error)}`);
    if (responseAction.verification) {
      lines.push(`- Verification: **${mdEscape(responseAction.verification.status)}** via ${mdEscape(responseAction.verification.method ?? '—')}${responseAction.verification.checkedAt ? ` at ${mdEscape(responseAction.verification.checkedAt)}` : ''}`);
      lines.push(`- Verification details: \`${mdEscape(JSON.stringify(responseAction.verification.details ?? {}))}\``);
    }
  } else {
    lines.push('- No containment response action was requested.');
  }
  if (incident?.thehive?.caseId) {
    lines.push(`- TheHive case: ${mdEscape(incident.thehive.caseNumber ?? incident.thehive.caseId)} (${mdEscape(incident.thehive.url ?? 'no url')})`);
  }
  lines.push('');

  lines.push('## 6. Investigation findings', '');
  lines.push(`Investigation state: **${mdEscape(investigation.status ?? 'not started')}**${investigation.completedAt ? `, completed ${mdEscape(new Date(String(investigation.completedAt)).toISOString())}` : ''}.`, '');
  lines.push('### 6.1 Threat intelligence', '');
  const localMatches = Array.isArray(intel.localMatches) ? (intel.localMatches as Array<Json>) : [];
  const externalChecks = Array.isArray(intel.externalChecks) ? (intel.externalChecks as Array<Json>) : [];
  if (localMatches.length === 0 && externalChecks.length === 0) lines.push('- No intelligence results recorded.', '');
  for (const match of localMatches) lines.push(`- Local match: \`${mdEscape(match.value)}\` (${mdEscape(match.type)}), sources ${mdEscape(match.sources ? JSON.stringify(match.sources) : match.source ?? 'unknown')}, confidence ${mdEscape(match.confidence ?? '—')}`);
  for (const check of externalChecks) lines.push(`- ${mdEscape(check.provider ?? 'external')} lookup for \`${mdEscape(check.indicator)}\`: **${mdEscape(check.status)}** — ${mdEscape(check.summary ?? '')}`);
  lines.push('');
  lines.push('### 6.2 TheHive case management', '');
  lines.push(`- Status: **${mdEscape(thehive.status ?? 'not started')}** — ${mdEscape(thehive.detail ?? thehive.error ?? 'no detail')}`, '');
  lines.push('### 6.3 Cortex analyzer results', '');
  const analyzers = Array.isArray(cortex.analyzers) ? (cortex.analyzers as Array<Json>) : [];
  if (analyzers.length === 0) lines.push(`- ${mdEscape(cortex.detail ?? 'No Cortex analysis recorded')}`, '');
  for (const analyzer of analyzers) {
    lines.push(`- **${mdEscape(analyzer.name)}**: status ${mdEscape(analyzer.status)}${analyzer.level ? `, level ${mdEscape(analyzer.level)}` : ''}${analyzer.jobId ? `, job \`${mdEscape(analyzer.jobId)}\`` : ''}${analyzer.error ? ` — error: ${mdEscape(analyzer.error)}` : ''}`);
    if (analyzer.summary) lines.push(`  - Summary: ${mdEscape(analyzer.summary).slice(0, 600)}`);
  }
  lines.push('');
  lines.push('### 6.4 Velociraptor DFIR collections', '');
  const collections = Array.isArray(dfir.collections) ? (dfir.collections as Array<Json>) : [];
  if (collections.length === 0) lines.push(`- ${mdEscape(dfir.detail ?? 'No DFIR collection recorded')}`, '');
  for (const collection of collections) {
    lines.push(`- Artifact **${mdEscape(collection.artifact)}**: ${collection.error ? `error — ${mdEscape(collection.error)}` : `collection \`${mdEscape(collection.id)}\`, flow \`${mdEscape(collection.flowId)}\`, state ${mdEscape(collection.state)}, rows ${mdEscape(collection.rowCount)}`}`);
  }
  lines.push('');

  lines.push('## 7. Timeline', '');
  for (const entry of timeline) {
    lines.push(`- ${mdEscape(entry.at ? new Date(String(entry.at)).toISOString() : '—')} — **${mdEscape(entry.type ?? 'event')}** by ${mdEscape(entry.actor ?? 'system')}: ${mdEscape(entry.message ?? '')}`);
  }
  lines.push('');

  lines.push('## 8. Recommendations', '');
  const recs: string[] = [];
  const containmentExecuted = Boolean(responseAction?.executedAt) || String(responseAction?.status ?? '') === 'executed';
  if (decision.chosenAction === 'block_ip' && containmentExecuted) {
    recs.push(`Containment (${String(asRecord(responseAction?.parameters).command ?? 'firewall-drop')} for ${String(decision.srcIp ?? 'the source')} on ${String(decision.targetHostname ?? 'the target')}) was executed as a timed response action; confirm the rule expired or remove it when the investigation closes, then re-test connectivity.`);
  } else if (decision.chosenAction === 'block_ip') {
    recs.push('Containment is not yet verified/completed; complete approval, execution and telemetry verification.');
  } else {
    recs.push('Review the evidence above and choose block, investigate or dismiss in the Decision Desk.');
  }
  recs.push('Validate findings with the asset owner and update the linked TheHive case before closure.');
  if (decision.isTest) recs.push('This decision was produced from a synthetic test alert; do not treat it as production incident evidence.');
  for (const rec of recs) lines.push(`- ${rec}`);
  lines.push('');
  lines.push('## 9. Evidence integrity', '');
  lines.push(`- Decision timeline entries: ${timeline.length}; triage checks: ${checks.length}; report version ${version}.`);
  lines.push('- All operational actions (approval, execution, verification, investigation) are recorded in the Babushka audit hash chain.');
  lines.push('');

  const markdown = lines.join('\n');
  decision.report = { title, markdown, generatedAt: now, generatedBy: actor.email, version };
  if (['pending', 'investigating', 'report_ready'].includes(decision.status)) decision.status = 'report_ready';
  decision.timeline = [
    ...(decision.timeline ?? []),
    { at: now, actor: actor.email, type: 'report_generated', message: `Report v${version} generated (${markdown.length} chars)` },
  ];
  await decision.save();
  await recordAudit({
    action: 'decisions.report_generated',
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'decision', id: decisionId },
    outcome: 'success',
    details: { version, length: markdown.length },
  });
  return { title, markdown, generatedAt: now, version };
}

export async function decisionStats(): Promise<Record<string, unknown>> {
  const [byStatus, bySeverity, total, pending, reports] = await Promise.all([
    Decision.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]),
    Decision.aggregate([{ $group: { _id: '$severity', count: { $sum: 1 } } }]),
    Decision.countDocuments({}),
    Decision.countDocuments({ status: { $in: ['pending', 'investigating', 'block_requested', 'block_approved', 'report_ready'] } }),
    Decision.countDocuments({ 'report.version': { $gte: 1 } }),
  ]);
  return {
    total,
    open: pending,
    reports,
    byStatus: byStatus.map((row) => ({ status: row._id, count: row.count })),
    bySeverity: bySeverity.map((row) => ({ severity: row._id, count: row.count })),
  };
}

export { logger };
