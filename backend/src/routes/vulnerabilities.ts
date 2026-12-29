import { Router } from 'express';
import { z } from 'zod';
import { asyncHandler, escapeRegex, paginated } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateBody, validateParams, validateQuery } from '../middleware/validate';
import { writeLimiter } from '../middleware/rateLimit';
import { Finding, Assessment } from '../models/findings';
import { Asset } from '../models/assets';
import { resolveIntegration } from '../integrations/service';
import { WazuhClient, type WazuhScaPolicy } from '../integrations/wazuh';
import { startAssessment } from '../services/assessmentService';
import { recordAudit } from '../services/auditService';
import { actorOf, params, query } from './helpers';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'informational'];
const OPEN_VULN_STATUSES = ['open', 'reopened', 'acknowledged', 'remediation_pending'];
const VULN_SOURCES = ['osv', 'wazuh-vulnerability'];

export const vulnerabilitiesRouter = Router();
vulnerabilitiesRouter.use(requireAuth);

const vulnListSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).optional(),
  pageSize: z.coerce.number().int().min(1).max(200).optional(),
  severity: z.string().max(80).optional(),
  status: z.string().max(160).optional(),
  source: z.string().max(120).optional(),
  assetId: z.string().max(200).optional(),
  cve: z.string().max(40).optional(),
  search: z.string().max(200).optional(),
});

vulnerabilitiesRouter.get(
  '/',
  requirePermission('findings:read'),
  validateQuery(vulnListSchema),
  asyncHandler(async (req, res) => {
    const q = query<z.infer<typeof vulnListSchema>>(req);
    const page = q.page ?? 1;
    const pageSize = q.pageSize ?? 25;
    const baseMatch: Record<string, unknown> = { category: 'vulnerability', source: { $in: VULN_SOURCES } };
    if (q.assetId) baseMatch.assetId = q.assetId;
    if (q.source) baseMatch.source = { $in: q.source.split(',').filter((source) => VULN_SOURCES.includes(source)) };
    const listFilter: Record<string, unknown> = { ...baseMatch };
    if (q.severity) listFilter.severity = { $in: q.severity.split(',') };
    if (q.status) listFilter.status = { $in: q.status.split(',') };
    if (q.cve) listFilter.cve = q.cve.toUpperCase();
    if (q.search) {
      const rx = new RegExp(escapeRegex(q.search), 'i');
      listFilter.$or = [{ title: rx }, { description: rx }, { cve: rx }, { controlRef: rx }, { assetHostname: rx }];
    }

    const severityRankExpr = {
      $switch: {
        branches: SEVERITY_ORDER.map((severity, index) => ({ case: { $eq: ['$severity', severity] }, then: index })),
        default: SEVERITY_ORDER.length,
      },
    };
    const [rawItems, total, bySeverity, byStatus, bySource, byAsset, byCve, latestOsv, assets, latestAssessment] = await Promise.all([
      Finding.aggregate([
        { $match: listFilter },
        { $addFields: { _severityRank: severityRankExpr } },
        { $sort: { _severityRank: 1, lastDetectedAt: -1, _id: 1 } },
        { $skip: (page - 1) * pageSize },
        { $limit: pageSize },
        { $project: { _severityRank: 0 } },
      ]),
      Finding.countDocuments(listFilter),
      Finding.aggregate([{ $match: { ...baseMatch, status: { $in: OPEN_VULN_STATUSES } } }, { $group: { _id: '$severity', count: { $sum: 1 } } }]),
      Finding.aggregate([{ $match: baseMatch }, { $group: { _id: '$status', count: { $sum: 1 } } }]),
      Finding.aggregate([{ $match: { ...baseMatch, status: { $in: OPEN_VULN_STATUSES } } }, { $group: { _id: '$source', count: { $sum: 1 } } }]),
      Finding.aggregate([
        { $match: { ...baseMatch, status: { $in: OPEN_VULN_STATUSES } } },
        {
          $group: {
            _id: '$assetId',
            hostname: { $first: '$assetHostname' },
            total: { $sum: 1 },
            critical: { $sum: { $cond: [{ $eq: ['$severity', 'critical'] }, 1, 0] } },
            high: { $sum: { $cond: [{ $eq: ['$severity', 'high'] }, 1, 0] } },
            medium: { $sum: { $cond: [{ $eq: ['$severity', 'medium'] }, 1, 0] } },
            low: { $sum: { $cond: [{ $eq: ['$severity', 'low'] }, 1, 0] } },
            lastDetectedAt: { $max: '$lastDetectedAt' },
          },
        },
        { $sort: { total: -1 } },
      ]),
      Finding.aggregate([
        { $match: { ...baseMatch, status: { $in: OPEN_VULN_STATUSES } } },
        { $group: { _id: { cve: '$cve', title: { $substrCP: ['$title', 0, 180] } }, count: { $sum: 1 }, maxSeverity: { $first: '$severity' } } },
        { $sort: { count: -1 } },
        { $limit: 12 },
      ]),
      Assessment.findOne({ sources: 'osv' }).sort({ createdAt: -1 }).select('runId status sources startedAt finishedAt durationMs stats errors').lean(),
      Asset.find({}).select('assetId hostname ip os vulnSummary').lean(),
      Finding.findOne({ category: 'vulnerability', source: { $in: VULN_SOURCES } }).sort({ lastDetectedAt: -1 }).select('lastDetectedAt firstDetectedAt').lean(),
    ]);

    const severityCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
    for (const row of bySeverity) {
      const severity = String(row._id);
      if (severity in severityCounts) severityCounts[severity] = row.count;
    }
    const openTotal = Object.values(severityCounts).reduce((sum, count) => sum + count, 0);

    res.json({
      ...paginated(
        rawItems.map((item) => ({ ...item, _id: String(item._id) })),
        total,
        page,
        pageSize,
      ),
      summary: {
        open: { total: openTotal, ...severityCounts },
        byStatus: byStatus.map((row) => ({ status: row._id, count: row.count })),
        bySource: bySource.map((row) => ({ source: row._id, count: row.count })),
        byAsset: byAsset.map((row) => ({
          assetId: row._id,
          hostname: row.hostname,
          total: row.total,
          critical: row.critical,
          high: row.high,
          medium: row.medium,
          low: row.low,
          lastDetectedAt: row.lastDetectedAt,
        })),
        topItems: byCve
          .filter((row) => row._id?.cve)
          .map((row) => ({ cve: row._id.cve, title: row._id.title, count: row.count })),
        lastDetectedAt: latestAssessment?.lastDetectedAt ?? null,
        assets: assets.map((asset) => ({
          assetId: asset.assetId,
          hostname: asset.hostname,
          os: asset.os ? `${asset.os.name ?? ''} ${asset.os.version ?? ''}`.trim() : undefined,
          lastScanAt: asset.vulnSummary?.lastScanAt ?? null,
          open: asset.vulnSummary ? (asset.vulnSummary.critical ?? 0) + (asset.vulnSummary.high ?? 0) + (asset.vulnSummary.medium ?? 0) + (asset.vulnSummary.low ?? 0) : null,
        })),
        lastScan: latestOsv
          ? {
              runId: latestOsv.runId,
              status: latestOsv.status,
              startedAt: latestOsv.startedAt,
              finishedAt: latestOsv.finishedAt,
              durationMs: latestOsv.durationMs,
              sources: latestOsv.sources,
              osv: (latestOsv.stats as { osv?: unknown } | undefined)?.osv ?? [],
              errors: latestOsv.errors,
            }
          : null,
      },
    });
  }),
);

const scanSchema = z.object({
  assetIds: z.array(z.string().min(1).max(200)).max(100).optional(),
});

vulnerabilitiesRouter.post(
  '/scan',
  requirePermission('assessments:run'),
  writeLimiter,
  validateBody(scanSchema),
  asyncHandler(async (req, res) => {
    const body = req.body as z.infer<typeof scanSchema>;
    const actor = actorOf(req);
    const result = await startAssessment({
      trigger: 'manual',
      sources: ['osv'],
      assetIds: body.assetIds,
      actor: { userId: actor.userId, email: actor.email, role: actor.role },
    });
    await recordAudit({
      action: 'vulnerabilities.scan_requested',
      actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
      resource: { type: 'assessment', id: result.assessmentId },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: { sources: ['osv'], assetIds: body.assetIds ?? null, runId: result.runId },
    });
    res.status(202).json({
      ...result,
      message: 'OSV.dev vulnerability scan queued against the installed package inventory. Poll the assessment for progress.',
    });
  }),
);

// ------------------------------------------------------------------ compliance

export const complianceRouter = Router();
complianceRouter.use(requireAuth);

interface AssetComplianceRow {
  assetId: string;
  hostname: string;
  ip?: string;
  os?: string;
  agentId?: string;
  agentStatus?: string;
  policies: WazuhScaPolicy[];
  score: number | null;
  pass: number;
  fail: number;
  invalid: number;
  total: number;
  error?: string;
}

function summarizePolicies(policies: WazuhScaPolicy[]): { pass: number; fail: number; invalid: number; total: number; score: number | null } {
  const pass = policies.reduce((sum, policy) => sum + policy.pass, 0);
  const fail = policies.reduce((sum, policy) => sum + policy.fail, 0);
  const invalid = policies.reduce((sum, policy) => sum + policy.invalid, 0);
  const total = policies.reduce((sum, policy) => sum + policy.total, 0);
  const weighted = pass + fail > 0 ? Math.round((pass / (pass + fail)) * 1000) / 10 : null;
  return { pass, fail, invalid, total, score: weighted };
}

async function wazuhScaClient(): Promise<WazuhClient | null> {
  const wazuh = await resolveIntegration('wazuh');
  if (!wazuh.enabled || !wazuh.configured) return null;
  return new WazuhClient(wazuh);
}

complianceRouter.get(
  '/',
  requirePermission('findings:read'),
  asyncHandler(async (_req, res) => {
    const wazuh = await resolveIntegration('wazuh');
    const client = await wazuhScaClient();
    const [assets, baselineFindings, lastBaseline] = await Promise.all([
      Asset.find({}).sort({ hostname: 1 }).select('assetId hostname ip os agent').lean(),
      Finding.aggregate([
        { $match: { source: 'wazuh-sca', category: 'baseline', status: { $in: ['open', 'reopened'] } } },
        { $group: { _id: '$assetId', count: { $sum: 1 } } },
      ]),
      Assessment.findOne({ sources: 'wazuh-sca' }).sort({ createdAt: -1 }).select('runId status startedAt finishedAt stats').lean(),
    ]);
    const baselineByAsset = new Map(baselineFindings.map((row) => [String(row._id), row.count]));
    const base = {
      generatedAt: new Date(),
      integration: {
        enabled: wazuh.enabled,
        configured: wazuh.configured,
        state: wazuh.status?.state ?? 'unknown',
        message: wazuh.status?.message,
        lastCheckedAt: wazuh.status?.lastCheckedAt ?? null,
        missing: wazuh.missing ?? [],
      },
      lastBaseline: lastBaseline
        ? { runId: lastBaseline.runId, status: lastBaseline.status, startedAt: lastBaseline.startedAt, finishedAt: lastBaseline.finishedAt }
        : null,
    };
    if (!client) {
      res.json({
        ...base,
        connected: false,
        error: `Wazuh is not enabled/configured (${(wazuh.missing ?? []).join(', ') || 'disabled'}); live SCA compliance data is unavailable`,
        assets: [],
        summary: null,
      });
      return;
    }
    try {
      const rows: AssetComplianceRow[] = [];
      const withAgents = assets.filter((asset) => asset.agent?.id);
      const queue = [...withAgents];
      const worker = async () => {
        while (queue.length > 0) {
          const asset = queue.shift();
          if (!asset?.agent?.id) continue;
          const entry: AssetComplianceRow = {
            assetId: asset.assetId,
            hostname: asset.hostname,
            ip: asset.ip ?? undefined,
            os: asset.os ? `${asset.os.name ?? ''} ${asset.os.version ?? ''}`.trim() : undefined,
            agentId: asset.agent.id,
            agentStatus: asset.agent.status,
            policies: [],
            score: null,
            pass: 0,
            fail: 0,
            invalid: 0,
            total: 0,
          };
          try {
            const policies = await client.scaPolicies(asset.agent.id);
            const summary = summarizePolicies(policies);
            entry.policies = policies;
            entry.score = summary.score;
            entry.pass = summary.pass;
            entry.fail = summary.fail;
            entry.invalid = summary.invalid;
            entry.total = summary.total;
          } catch (err) {
            entry.error = (err as Error).message.slice(0, 400);
          }
          rows.push(entry);
        }
      };
      await Promise.all(Array.from({ length: Math.min(3, Math.max(1, withAgents.length)) }, () => worker()));
      rows.sort((left, right) => left.hostname.localeCompare(right.hostname));
      const allPolicies = rows.flatMap((row) => row.policies);
      const overall = summarizePolicies(allPolicies);
      res.json({
        ...base,
        connected: true,
        assets: rows.map((row) => ({ ...row, openBaselineFindings: baselineByAsset.get(row.assetId) ?? 0 })),
        summary: {
          assets: rows.length,
          assetsWithPolicies: rows.filter((row) => row.policies.length > 0).length,
          assetsWithErrors: rows.filter((row) => row.error).length,
          policies: allPolicies.length,
          totalChecks: overall.total,
          passed: overall.pass,
          failed: overall.fail,
          invalid: overall.invalid,
          weightedScore: overall.score,
          openBaselineFindings: baselineFindings.reduce((sum, row) => sum + row.count, 0),
        },
      });
    } catch (err) {
      res.json({
        ...base,
        connected: false,
        error: `Live Wazuh SCA query failed: ${(err as Error).message}`,
        assets: [],
        summary: null,
      });
    }
  }),
);

const policyParams = z.object({
  agentId: z.string().regex(/^[0-9A-Za-z._-]{1,40}$/, 'Invalid Wazuh agent id'),
  policyId: z.string().min(1).max(160),
});

complianceRouter.get(
  '/policy/:agentId/:policyId',
  requirePermission('findings:read'),
  validateParams(policyParams),
  asyncHandler(async (req, res) => {
    const { agentId, policyId } = params<z.infer<typeof policyParams>>(req);
    const client = await wazuhScaClient();
    if (!client) throw errors.notConfigured('Wazuh');
    const asset = await Asset.findOne({ 'agent.id': agentId }).select('assetId hostname ip os agent').lean();
    const [policies, checks, findings] = await Promise.all([
      client.scaPolicies(agentId),
      client.scaChecks(agentId, policyId),
      asset ? Finding.find({ assetId: asset.assetId, source: 'wazuh-sca', controlRef: policyId }).sort({ severity: 1, lastDetectedAt: -1 }).limit(500).lean() : Promise.resolve([]),
    ]);
    const policy = policies.find((entry) => entry.policyId === policyId) ?? null;
    if (!policy && checks.length === 0) {
      throw errors.notFound(`Policy ${policyId} was not returned by Wazuh for agent ${agentId}`);
    }
    const passed = checks.filter((check) => check.result === 'passed');
    const failed = checks.filter((check) => check.result === 'failed');
    const invalid = checks.filter((check) => check.result === 'invalid');
    const frameworks = new Map<string, { name: string; passed: number; failed: number; total: number }>();
    for (const check of checks) {
      for (const compliance of check.compliance ?? []) {
        const framework = compliance.split(' ')[0] ?? compliance;
        const key = framework || compliance;
        const entry = frameworks.get(key) ?? { name: key, passed: 0, failed: 0, total: 0 };
        entry.total += 1;
        if (check.result === 'passed') entry.passed += 1;
        else if (check.result === 'failed') entry.failed += 1;
        frameworks.set(key, entry);
      }
    }
    res.json({
      generatedAt: new Date(),
      agentId,
      policyId,
      asset: asset ? { assetId: asset.assetId, hostname: asset.hostname, ip: asset.ip, os: asset.os } : null,
      policy,
      summary: {
        total: checks.length,
        passed: passed.length,
        failed: failed.length,
        invalid: invalid.length,
        score: passed.length + failed.length > 0 ? Math.round((passed.length / (passed.length + failed.length)) * 1000) / 10 : policy?.score ?? null,
      },
      frameworks: [...frameworks.values()].sort((left, right) => right.total - left.total),
      failed: failed.map((check) => ({ ...check })),
      invalid: invalid.map((check) => ({ ...check, description: check.description, result: check.result })),
      findings: findings.map((finding) => ({ ...finding, _id: String(finding._id) })),
    });
  }),
);
