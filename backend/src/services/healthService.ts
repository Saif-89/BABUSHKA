import os from 'node:os';
import { databaseReady } from '../core/db';
import { config, redactedConfigSummary } from '../config';
import { Alert, Incident } from '../models/alerts';
import { Asset } from '../models/assets';
import { Finding, Assessment } from '../models/findings';
import { HuntingCampaign, HuntingResult } from '../models/hunting';
import { ThreatIndicator } from '../models/intel';
import { RemediationProposal, RemediationExecution } from '../models/remediation';
import { AiAnalysis } from '../models/ai';
import { WorkflowExecution } from '../models/platform';
import { resolveAllIntegrations } from '../integrations/service';
import { schedulerState } from './schedulerService';

const startedAt = new Date();

export async function platformHealth(): Promise<Record<string, unknown>> {
  const integrations = await resolveAllIntegrations();
  const integrationSummary = Object.values(integrations).map((integration) => ({
    key: integration.key,
    name: integration.definition.name,
    category: integration.definition.category,
    enabled: integration.enabled,
    configured: integration.configured,
    state: integration.status.state,
    message: integration.status.message,
    lastCheckedAt: integration.status.lastCheckedAt,
    lastSuccessAt: integration.status.lastSuccessAt,
    lastErrorAt: integration.status.lastErrorAt,
    missing: integration.missing,
  }));
  const configured = integrationSummary.filter((entry) => entry.configured).length;
  const connected = integrationSummary.filter((entry) => entry.state === 'connected').length;
  return {
    status: databaseReady() ? 'ok' : 'degraded',
    version: '1.0.0',
    startedAt,
    uptimeSeconds: Math.round((Date.now() - startedAt.getTime()) / 1000),
    database: { ready: databaseReady(), name: config.mongodbDatabase },
    host: {
      platform: process.platform,
      node: process.version,
      cpus: os.cpus().length,
      loadAverage: os.loadavg(),
      memoryUsedMb: Math.round((os.totalmem() - os.freemem()) / 1024 / 1024),
      memoryTotalMb: Math.round(os.totalmem() / 1024 / 1024),
    },
    integrations: integrationSummary,
    integrationSummary: { total: integrationSummary.length, configured, connected },
    scheduler: schedulerState(),
    config: redactedConfigSummary(),
    environment: config.nodeEnv,
  };
}

export async function readiness(): Promise<{ ready: boolean; checks: Array<{ name: string; ready: boolean; detail?: string }> }> {
  const checks = [
    {
      name: 'database',
      ready: databaseReady(),
      detail: databaseReady() ? 'MongoDB connected' : 'MongoDB is not connected',
    },
    {
      name: 'encryption_key',
      ready: config.encryptionKey.length === 32,
      detail: config.encryptionKey.length === 32 ? 'AES-256 key loaded' : 'Encryption key invalid',
    },
  ];
  return { ready: checks.every((check) => check.ready), checks };
}

export async function dashboardSummary(): Promise<Record<string, unknown>> {
  const now = new Date();
  const dayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
  const [
    alerts24h,
    alertsBySeverity,
    openIncidents,
    assets,
    agentStatus,
    findingsOpen,
    findingsBySeverity,
    assessments,
    hunts,
    openHuntResults,
    intelActive,
    pendingProposals,
    failedExecutions,
    aiAnalyses,
    workflows24h,
    recentAlerts,
    lastAssessment,
    lastHunt,
  ] = await Promise.all([
    Alert.countDocuments({ timestamp: { $gte: dayAgo } }),
    Alert.aggregate([{ $match: { timestamp: { $gte: dayAgo } } }, { $group: { _id: '$severity', count: { $sum: 1 } } }]),
    Incident.countDocuments({ status: { $in: ['open', 'investigating', 'contained'] } }),
    Asset.countDocuments({}),
    Asset.aggregate([{ $group: { _id: '$agent.status', count: { $sum: 1 } } }]),
    Finding.countDocuments({ status: { $in: ['open', 'reopened', 'acknowledged', 'remediation_pending'] } }),
    Finding.aggregate([
      { $match: { status: { $in: ['open', 'reopened', 'acknowledged', 'remediation_pending'] } } },
      { $group: { _id: '$severity', count: { $sum: 1 } } },
    ]),
    Assessment.countDocuments({ startedAt: { $gte: weekAgo } }),
    HuntingCampaign.countDocuments({ startedAt: { $gte: weekAgo } }),
    HuntingResult.countDocuments({ status: 'new' }),
    ThreatIndicator.countDocuments({ active: true, expiresAt: { $not: { $lt: now } } }),
    RemediationProposal.countDocuments({ status: 'pending_approval' }),
    RemediationExecution.countDocuments({ status: 'failed', createdAt: { $gte: weekAgo } }),
    AiAnalysis.countDocuments({ createdAt: { $gte: weekAgo } }),
    WorkflowExecution.countDocuments({ createdAt: { $gte: dayAgo } }),
    Alert.find({}).sort({ timestamp: -1 }).limit(8).select('eventId severity eventType timestamp rule.description asset.hostname source status incidentId isTest').lean(),
    Assessment.findOne({}).sort({ createdAt: -1 }).lean(),
    HuntingCampaign.findOne({}).sort({ createdAt: -1 }).lean(),
  ]);
  return {
    reactive: {
      alerts24h,
      alertsBySeverity: alertsBySeverity.map((entry) => ({ severity: entry._id, count: entry.count })),
      openIncidents,
      workflows24h,
      recentAlerts,
    },
    proactive: {
      assets,
      agentStatus: agentStatus.map((entry) => ({ status: entry._id ?? 'unknown', count: entry.count })),
      findingsOpen,
      findingsBySeverity: findingsBySeverity.map((entry) => ({ severity: entry._id, count: entry.count })),
      assessments7d: assessments,
      hunts7d: hunts,
      openHuntResults,
      intelActive,
      lastAssessment: lastAssessment
        ? { runId: lastAssessment.runId, status: lastAssessment.status, finishedAt: lastAssessment.finishedAt, stats: lastAssessment.stats }
        : null,
      lastHunt: lastHunt
        ? { runId: lastHunt.runId, status: lastHunt.status, finishedAt: lastHunt.finishedAt, stats: lastHunt.stats }
        : null,
    },
    remediation: { pendingProposals, failedExecutions7d: failedExecutions, executionEnabled: config.remediation.enabled },
    ai: { analyses7d: aiAnalyses },
    generatedAt: now,
  };
}
