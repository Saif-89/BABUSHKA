import crypto from 'node:crypto';
import { Assessment, Finding } from '../models/findings';
import { Asset } from '../models/assets';
import { WorkflowExecution } from '../models/platform';
import { config } from '../config';
import { errors } from '../core/errors';
import { logger } from '../core/logger';
import { randomId } from '../core/ids';
import { ipMatchesAllowlist } from '../utils/network';
import { resolveIntegration, recordIntegrationError } from '../integrations/service';
import { WazuhClient, type WazuhScaPolicy } from '../integrations/wazuh';
import { createExecutor, type RemoteExecutor } from '../integrations/executor';
import {
  OpenScapScanner,
  LynisScanner,
  categorizeText,
  severityForText,
  type RawFinding,
  type ScannerAdapter,
  type ScannerResult,
} from '../integrations/scanners';
import { OsvClient, buildOsvFindings, osvEcosystem, type OsvRawVuln } from '../integrations/osv';
import { recordAudit } from './auditService';

export interface RunAssessmentOptions {
  trigger?: 'manual' | 'scheduled' | 'orchestration' | 'verification';
  sources?: string[];
  assetIds?: string[];
  actor?: { userId?: string; email?: string; role?: string; service?: string };
}

const DEFAULT_SOURCES = ['wazuh-vulnerability', 'wazuh-sca', 'osv', 'lynis', 'openscap'];

const activeRuns = new Set<string>();

export function assessmentSources(): Array<{ id: string; name: string; requires: string }> {
  return [
    { id: 'wazuh-vulnerability', name: 'Wazuh vulnerability detection', requires: 'wazuh' },
    { id: 'wazuh-sca', name: 'Wazuh Security Configuration Assessment', requires: 'wazuh' },
    { id: 'osv', name: 'OSV.dev package vulnerability scan (Wazuh package inventory)', requires: 'wazuh package inventory + osv.dev' },
    { id: 'lynis', name: 'Lynis host audit', requires: 'lynis + executor' },
    { id: 'openscap', name: 'OpenSCAP XCCDF baseline', requires: 'openscap + executor' },
  ];
}

async function enabledSources(requested?: string[]): Promise<string[]> {
  const sources = requested && requested.length > 0 ? requested : DEFAULT_SOURCES;
  const wazuh = await resolveIntegration('wazuh');
  const executor = await resolveIntegration('executor');
  const lynis = await resolveIntegration('lynis');
  const openscap = await resolveIntegration('openscap');
  return sources.filter((source) => {
    if (source.startsWith('wazuh-')) return wazuh.enabled && wazuh.configured;
    if (source === 'osv') return wazuh.enabled && wazuh.configured;
    if (source === 'lynis') return lynis.enabled && lynis.configured && executor.configured;
    if (source === 'openscap') return openscap.enabled && openscap.configured && executor.configured;
    return false;
  });
}

export async function startAssessment(options: RunAssessmentOptions = {}): Promise<{ runId: string; assessmentId: string; sources: string[]; status: string }> {
  const sources = await enabledSources(options.sources);
  if (sources.length === 0) {
    throw errors.conflict(
      'No assessment source is enabled and configured. Configure Wazuh, Lynis or OpenSCAP before running an assessment.',
    );
  }
  const runId = randomId('asm');
  const assessment = await Assessment.create({
    runId,
    trigger: options.trigger ?? 'manual',
    sources,
    status: 'queued',
    triggeredBy: options.actor?.userId,
    triggeredByService: options.actor?.service,
    scope: { assetIds: options.assetIds ?? [], allAssets: !options.assetIds || options.assetIds.length === 0 },
  });
  void processAssessment(String(assessment._id), sources, options).catch((err) => {
    logger.error({ err, runId }, 'assessment run failed');
  });
  await recordAudit({
    action: 'assessments.started',
    actor: options.actor?.userId
      ? { type: 'user', userId: options.actor.userId, email: options.actor.email, role: options.actor.role as never }
      : options.actor?.service
        ? { type: 'service', label: options.actor.service }
        : { type: 'system', label: 'scheduler' },
    resource: { type: 'assessment', id: String(assessment._id), name: runId },
    outcome: 'success',
    details: { sources, assetIds: options.assetIds },
  });
  return { runId, assessmentId: String(assessment._id), sources, status: assessment.status };
}

interface AssetFindingStats {
  created: number;
  updated: number;
  resolved: number;
  bySeverity: Record<string, number>;
}

function fingerprintFor(source: string, assetId: string, finding: RawFinding): string {
  return crypto
    .createHash('sha256')
    .update(`${source}|${assetId}|${finding.category}|${finding.controlRef ?? finding.cve ?? finding.fingerprintKey}`)
    .digest('hex');
}

async function persistFindings(
  assetId: string,
  assetObjectId: unknown,
  hostname: string,
  assessmentId: string,
  source: string,
  findings: RawFinding[],
  isTest: boolean,
): Promise<AssetFindingStats> {
  const stats: AssetFindingStats = { created: 0, updated: 0, resolved: 0, bySeverity: {} };
  const seen: string[] = [];
  const now = new Date();
  for (const raw of findings) {
    if (!raw.evidence || raw.evidence.length === 0) continue; // never persist an unevidenced finding
    const fingerprint = fingerprintFor(source, assetId, raw);
    seen.push(fingerprint);
    const existing = await Finding.findOne({ fingerprint });
    const severity = raw.severity;
    stats.bySeverity[severity] = (stats.bySeverity[severity] ?? 0) + 1;
    if (existing) {
      await Finding.updateOne(
        { fingerprint },
        {
          $set: {
            severity,
            title: raw.title.slice(0, 400),
            description: raw.description.slice(0, 8000),
            evidence: raw.evidence.slice(0, 20),
            remediation: raw.remediation?.slice(0, 8000),
            expected: raw.expected?.slice(0, 4000),
            observed: raw.observed?.slice(0, 8000),
            benchmark: raw.benchmark,
            cve: raw.cve,
            controlRef: raw.controlRef,
            confidence: raw.confidence,
            lastDetectedAt: now,
            assessmentId,
            ...(existing.status === 'resolved' ? { status: 'reopened', resolvedAt: undefined } : {}),
          },
        },
      );
      stats.updated += 1;
    } else {
      await Finding.create({
        fingerprint,
        assetId,
        asset: assetObjectId,
        assetHostname: hostname,
        source,
        category: raw.category,
        title: raw.title.slice(0, 400),
        description: raw.description.slice(0, 8000),
        severity,
        evidence: raw.evidence.slice(0, 20),
        cve: raw.cve,
        controlRef: raw.controlRef,
        benchmark: raw.benchmark,
        expected: raw.expected?.slice(0, 4000),
        observed: raw.observed?.slice(0, 8000),
        remediation: raw.remediation?.slice(0, 8000),
        confidence: raw.confidence,
        status: 'open',
        firstDetectedAt: now,
        lastDetectedAt: now,
        assessmentId,
        verification: { result: 'pending', method: 'not_verified' },
        tags: raw.tags ?? [],
        isTest,
      });
      stats.created += 1;
    }
  }

  // A successful source scan is a verification pass: findings from that source
  // that were not observed again are resolved. Failed sources never resolve findings.
  const resolved = await Finding.updateMany(
    {
      assetId,
      source,
      status: { $in: ['open', 'acknowledged', 'reopened', 'remediation_pending'] },
      fingerprint: { $nin: seen },
    },
    {
      $set: {
        status: 'resolved',
        resolvedAt: now,
        verification: { method: 'reassessment', lastVerifiedAt: now, result: 'verified' },
      },
    },
  );
  stats.resolved = resolved.modifiedCount;
  return stats;
}

function mapWazuhSeverity(raw: string | undefined, cvss3?: number, cvss2?: number): RawFinding['severity'] {
  const value = (raw ?? '').toLowerCase();
  if (value.includes('critical')) return 'critical';
  if (value.includes('high')) return 'high';
  if (value.includes('medium') || value.includes('moderate')) return 'medium';
  if (value.includes('low')) return 'low';
  const score = cvss3 ?? cvss2;
  if (score !== undefined) {
    if (score >= 9) return 'critical';
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    return 'low';
  }
  return 'medium';
}

async function wazuhVulnerabilityFindings(client: WazuhClient, agentId: string, hostname: string): Promise<ScannerResult> {
  const started = Date.now();
  try {
    const items = await client.vulnerabilities(agentId);
    const findings: RawFinding[] = [];
    for (const item of items) {
      if (item.status && /resolved|fixed|removed/i.test(item.status)) continue;
      const severity = mapWazuhSeverity(item.severity, item.cvss3, item.cvss2);
      const packageName = item.packageName ?? 'unknown package';
      findings.push({
        source: 'wazuh-vulnerability',
        category: 'vulnerability',
        title: `${item.cve}${packageName !== 'unknown package' ? ` in ${packageName}` : ''}`,
        description:
          item.title ??
          `Wazuh vulnerability detection reports ${item.cve} affecting ${packageName}${item.packageVersion ? ` ${item.packageVersion}` : ''} on ${hostname}.`,
        severity,
        evidence: [
          {
            source: 'wazuh-vulnerability',
            description: 'Vulnerability record returned by the Wazuh API',
            observed: {
              cve: item.cve,
              package: packageName,
              installedVersion: item.packageVersion,
              architecture: item.architecture,
              cvss2: item.cvss2,
              cvss3: item.cvss3,
              status: item.status,
              condition: item.condition,
              published: item.published,
              updated: item.updated,
            },
            reference: `wazuh:vulnerability:${agentId}:${item.cve}`,
            collectedAt: new Date(),
          },
        ],
        cve: item.cve,
        controlRef: item.cve,
        benchmark: 'Wazuh vulnerability detection',
        expected: 'Installed package is not affected by the reported CVE',
        observed: `Detected ${item.cve} in ${packageName} ${item.packageVersion ?? ''} (status: ${item.status ?? 'unknown'})`.trim(),
        remediation: `Review the vendor advisory for ${item.cve} and update ${packageName} to a fixed version after testing. Babushka does not infer the fixed version.`,
        confidence: 0.9,
        fingerprintKey: `${item.cve}:${packageName}`,
        tags: ['vulnerability', item.cve],
      });
    }
    return { source: 'wazuh-vulnerability', status: 'ok', findings, durationMs: Date.now() - started, metadata: { records: items.length } };
  } catch (err) {
    return {
      source: 'wazuh-vulnerability',
      status: 'failed',
      findings: [],
      error: `Wazuh vulnerability query failed for ${hostname}: ${(err as Error).message}`,
      durationMs: Date.now() - started,
    };
  }
}

async function wazuhScaFindings(client: WazuhClient, agentId: string, hostname: string): Promise<ScannerResult & { policies: WazuhScaPolicy[] }> {
  const started = Date.now();
  try {
    const policies = await client.scaPolicies(agentId);
    const findings: RawFinding[] = [];
    for (const policy of policies) {
      let checks;
      try {
        checks = await client.scaChecks(agentId, policy.policyId);
      } catch (err) {
        findings.push({
          source: 'wazuh-sca',
          category: 'baseline',
          title: `SCA policy ${policy.name} could not be read`,
          description: `Wazuh SCA policy ${policy.policyId} exists but its checks could not be retrieved: ${(err as Error).message}`,
          severity: 'low',
          evidence: [{ source: 'wazuh-sca', observed: { policyId: policy.policyId, error: (err as Error).message }, collectedAt: new Date() }],
          controlRef: `SCA:${policy.policyId}:unreadable`,
          confidence: 0.8,
          fingerprintKey: `sca-unreadable:${policy.policyId}`,
          tags: ['sca'],
        });
        continue;
      }
      for (const check of checks) {
        if (check.result !== 'failed') continue;
        const title = check.title || check.id;
        const category = categorizeText(`${title} ${check.description ?? ''} ${check.rationale ?? ''}`);
        findings.push({
          source: 'wazuh-sca',
          category,
          title: title.slice(0, 300),
          description: (check.description ?? check.rationale ?? title).slice(0, 8000),
          severity: severityForText(title),
          evidence: [
            {
              source: 'wazuh-sca',
              description: `SCA check ${check.id} failed`,
              observed: { result: 'failed', reason: check.reason, command: check.command, file: check.file, process: check.process },
              expected: check.rationale ?? 'Check passes the policy baseline',
              reference: `wazuh:sca:${agentId}:${policy.policyId}:${check.id}`,
              collectedAt: new Date(),
            },
          ],
          controlRef: `${policy.policyId}:${check.id}`,
          benchmark: policy.name,
          expected: check.rationale ?? 'Check passes the policy baseline',
          observed: check.reason ?? 'failed',
          remediation: check.remediation ?? undefined,
          confidence: 0.9,
          fingerprintKey: `${policy.policyId}:${check.id}`,
          tags: ['sca', ...(check.compliance ?? []).slice(0, 10)],
        });
      }
      if (policy.total > 0 && policy.score < 70) {
        findings.push({
          source: 'wazuh-sca',
          category: 'baseline',
          title: `SCA policy ${policy.name} score is ${policy.score}`,
          description: `Policy ${policy.policyId} passes ${policy.pass}/${policy.total} checks (score ${policy.score}).`,
          severity: policy.score < 40 ? 'high' : 'medium',
          evidence: [
            {
              source: 'wazuh-sca',
              description: 'Policy score returned by Wazuh',
              observed: { score: policy.score, pass: policy.pass, fail: policy.fail, invalid: policy.invalid, total: policy.total },
              reference: `wazuh:sca:${agentId}:${policy.policyId}`,
              collectedAt: new Date(),
            },
          ],
          controlRef: `SCA:${policy.policyId}:score`,
          benchmark: policy.name,
          expected: 'Policy score >= 70',
          observed: String(policy.score),
          confidence: 0.95,
          fingerprintKey: `score:${policy.policyId}`,
          tags: ['sca', 'baseline'],
        });
      }
    }
    return {
      source: 'wazuh-sca',
      status: 'ok',
      findings,
      durationMs: Date.now() - started,
      policies,
      metadata: { policies: policies.length },
    };
  } catch (err) {
    return {
      source: 'wazuh-sca',
      status: 'failed',
      findings: [],
      policies: [],
      error: `Wazuh SCA query failed for ${hostname}: ${(err as Error).message}`,
      durationMs: Date.now() - started,
    };
  }
}

const OSV_MAX_PACKAGES = 1500;
const OSV_MAX_DETAILS = 220;
const OSV_MAX_FINDINGS = 200;

/**
 * OSV.dev package vulnerability scan. Reads the real installed package
 * inventory from the Wazuh syscollector API, queries the public OSV batch API
 * for the matching distribution ecosystem and records each advisory that
 * affects the installed version. No findings are invented when the ecosystem
 * is unsupported or the API fails.
 */
async function wazuhOsvFindings(
  wazuhClient: WazuhClient,
  agentId: string,
  hostname: string,
  os: { platform?: string; version?: string; name?: string } | undefined,
): Promise<ScannerResult> {
  const started = Date.now();
  const ecosystem = osvEcosystem(os);
  if (!ecosystem) {
    return {
      source: 'osv',
      status: 'skipped',
      findings: [],
      durationMs: Date.now() - started,
      error: `No OSV ecosystem mapping for ${os?.name ?? 'unknown OS'} ${os?.version ?? ''} on ${hostname}; skipped rather than guessing`,
    };
  }
  try {
    const installed = await wazuhClient.packages(agentId, OSV_MAX_PACKAGES);
    const unique = new Map<string, string>();
    for (const pkg of installed) {
      // Keep the full dpkg version including its epoch: OSV's Ubuntu records
      // compare against epoch-qualified versions, and stripping it makes
      // already-patched packages (e.g. 1:3.10-1ubuntu0.1) look vulnerable.
      const version = String(pkg.version ?? '').trim();
      if (!pkg.name || !version) continue;
      if (!unique.has(pkg.name)) unique.set(pkg.name, version);
      if (unique.size >= OSV_MAX_PACKAGES) break;
    }
    const packages = [...unique.entries()].map(([name, version]) => ({ name, version }));
    if (packages.length === 0) {
      return {
        source: 'osv',
        status: 'skipped',
        findings: [],
        durationMs: Date.now() - started,
        error: `Wazuh returned no installed packages for agent ${agentId} (${hostname}); OSV scan skipped`,
      };
    }
    const client = new OsvClient();
    const matches = await client.queryBatch(ecosystem, packages);
    const idSet = new Set<string>();
    for (const ids of matches.values()) for (const id of ids) idSet.add(id);
    const allIds = [...idSet];
    const idsToFetch = allIds.slice(0, OSV_MAX_DETAILS);
    const details = await client.fetchDetails(idsToFetch);
    const rawMatches: Array<{ packageName: string; packageVersion: string; vuln: OsvRawVuln }> = [];
    for (const [key, ids] of matches.entries()) {
      const version = key.slice(key.indexOf('@') + 1);
      const name = key.slice(0, key.indexOf('@'));
      for (const id of ids) {
        const vuln = details.get(id);
        if (vuln) rawMatches.push({ packageName: name, packageVersion: version, vuln });
      }
    }
    const builtResult = buildOsvFindings(rawMatches, ecosystem);
    const built = builtResult.findings;
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
    built.sort((left, right) => (rank[left.vuln.severity] ?? 9) - (rank[right.vuln.severity] ?? 9) || left.packageName.localeCompare(right.packageName));
    const capped = built.slice(0, OSV_MAX_FINDINGS);
    const now = new Date();
    const findings: RawFinding[] = capped.map(({ packageName, packageVersion, vuln }) => {
      const advisory = vuln.cve ?? vuln.id;
      const fixed = vuln.fixedVersions.length > 0
        ? `Upgrade ${packageName} to ${vuln.fixedVersions[0]} or later (${vuln.cve ?? vuln.id}).`
        : `No fixed version is published for ${packageName} in ${ecosystem} yet; track ${advisory} and apply vendor mitigations.`;
      const summarySuffix = vuln.summary ? ` — ${vuln.summary}` : '';
      return {
        source: 'osv',
        category: 'vulnerability',
        title: `${packageName} ${packageVersion}: ${advisory}${summarySuffix}`.slice(0, 320),
        description: (vuln.details || vuln.summary || `${advisory} affects ${packageName} ${packageVersion} in ${ecosystem}.`).slice(0, 8000),
        severity: vuln.severity,
        evidence: [
          {
            source: 'osv',
            description: `OSV advisory ${vuln.id} affects ${packageName} ${packageVersion} in ${ecosystem}`,
            observed: {
              package: packageName,
              installedVersion: packageVersion,
              ecosystem,
              osvId: vuln.id,
              aliases: vuln.aliases,
              severitySource: vuln.severitySource,
              fixedVersions: vuln.fixedVersions,
              published: vuln.published,
            },
            expected: vuln.fixedVersions.length > 0 ? `Version >= ${vuln.fixedVersions[0]}` : 'No fixed version published',
            reference: `https://osv.dev/vulnerability/${vuln.id}`,
            collectedAt: now,
          },
        ],
        cve: vuln.cve,
        controlRef: `${packageName}:${vuln.id}`,
        benchmark: ecosystem,
        expected: vuln.fixedVersions.length > 0 ? `Upgrade ${packageName} to ${vuln.fixedVersions.join(' or ')} or later` : 'No fixed version published',
        observed: `${packageName} ${packageVersion} is affected by ${advisory}`,
        remediation: fixed,
        confidence: 0.95,
        fingerprintKey: `${packageName}:${vuln.id}`,
        tags: ['osv', 'vulnerability', ecosystem, ...(vuln.cve ? [vuln.cve] : [])],
      };
    });
    return {
      source: 'osv',
      status: 'ok',
      findings,
      durationMs: Date.now() - started,
      metadata: {
        ecosystem,
        packagesInstalled: installed.length,
        packagesQueried: packages.length,
        affectedPackages: matches.size,
        advisoryIdsFound: allIds.length,
        advisoriesFetched: idsToFetch.length,
        advisoriesTruncated: Math.max(0, allIds.length - idsToFetch.length),
        usnRecordsUsed: builtResult.usnRecordsUsed,
        skippedUsn: builtResult.skippedUsn,
        advisoriesWithoutFix: builtResult.advisoriesWithoutFix,
        findingsTotal: built.length,
        findingsPersisted: findings.length,
        findingsCapped: Math.max(0, built.length - findings.length),
      },
    };
  } catch (err) {
    return {
      source: 'osv',
      status: 'failed',
      findings: [],
      durationMs: Date.now() - started,
      error: `OSV scan failed for ${hostname} (${ecosystem}): ${(err as Error).message}`,
    };
  }
}

async function runScanner(
  scanner: ScannerAdapter,
  integrationKey: string,
  asset: { assetId: string; hostname: string; ip?: string; os?: Record<string, unknown> },
  executor: RemoteExecutor,
): Promise<ScannerResult> {
  const resolved = await resolveIntegration(integrationKey);
  if (!resolved.enabled || !resolved.configured) {
    return { source: scanner.id, status: 'skipped', findings: [], error: `${scanner.id} is not enabled/configured`, durationMs: 0 };
  }
  if (config.scanners.targetAllowlist.length === 0) {
    return {
      source: scanner.id,
      status: 'skipped',
      findings: [],
      error: 'Scanner target allowlist is empty. Set BABUSHKA_SCANNER_TARGET_ALLOWLIST to permit scanner execution.',
      durationMs: 0,
    };
  }
  const targetHost = asset.ip ?? asset.hostname;
  const allowed = asset.ip
    ? ipMatchesAllowlist(asset.ip, config.scanners.targetAllowlist)
    : config.scanners.targetAllowlist.includes(asset.hostname);
  if (!allowed) {
    return { source: scanner.id, status: 'skipped', findings: [], error: `Target ${targetHost} is not in the scanner allowlist`, durationMs: 0 };
  }
  return scanner.scan({
    asset,
    executor,
    settings: resolved.settings,
    secrets: resolved.secrets,
  });
}

function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let cursor = 0;
  async function worker() {
    while (cursor < items.length) {
      const index = cursor++;
      results[index] = await fn(items[index]);
    }
  }
  return Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker())).then(() => results);
}

async function processAssessment(assessmentId: string, sources: string[], options: RunAssessmentOptions): Promise<void> {
  if (activeRuns.has(assessmentId)) return;
  activeRuns.add(assessmentId);
  const started = Date.now();
  try {
    const assessment = await Assessment.findByIdAndUpdate(
      assessmentId,
      { $set: { status: 'running', startedAt: new Date() } },
      { new: true },
    );
    if (!assessment) throw new Error('Assessment disappeared before execution');

    const query: Record<string, unknown> = {};
    if (options.assetIds && options.assetIds.length > 0) query.assetId = { $in: options.assetIds };
    else query.scanEnabled = { $ne: false };
    const assets = await Asset.find(query).limit(500).lean();
    if (assets.length === 0) {
      await Assessment.updateOne(
        { _id: assessmentId },
        {
          $set: { status: 'completed', finishedAt: new Date(), durationMs: Date.now() - started },
          $push: { errors: { source: 'inventory', message: 'No assets in scope; sync inventory from Wazuh first' } },
        },
      );
      return;
    }

    const wazuh = await resolveIntegration('wazuh');
    const wazuhClient = wazuh.enabled && wazuh.configured ? new WazuhClient(wazuh) : null;
    const executorResolved = await resolveIntegration('executor');
    const executor = executorResolved.configured ? createExecutor(executorResolved) : null;
    const scanners: Array<{ scanner: ScannerAdapter; key: string }> = [];
    if (sources.includes('lynis')) scanners.push({ scanner: new LynisScanner(), key: 'lynis' });
    if (sources.includes('openscap')) scanners.push({ scanner: new OpenScapScanner(), key: 'openscap' });

    const totals = {
      assetsScanned: 0,
      assetsFailed: 0,
      findingsCreated: 0,
      findingsUpdated: 0,
      findingsResolved: 0,
      findingsBySeverity: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 } as Record<string, number>,
    };
    let scannerBudget = config.scanners.maxAssetsPerRun;
    let hadPartialFailure = false;
    const osvStats: Array<Record<string, unknown>> = [];

    await mapLimit(assets, 3, async (asset) => {
      const assetFindings: AssetFindingStats = { created: 0, updated: 0, resolved: 0, bySeverity: {} };
      const perSource: Array<{ source: string; status: string; findings: number; error?: string; durationMs: number }> = [];
      const successfulSources: string[] = [];
      const scaPolicies: WazuhScaPolicy[] = [];
      let assetFailed = false;

      const applyResult = async (result: ScannerResult) => {
        perSource.push({ source: result.source, status: result.status, findings: result.findings.length, error: result.error, durationMs: result.durationMs });
        if (result.status === 'ok') {
          successfulSources.push(result.source);
          const stats = await persistFindings(
            asset.assetId,
            asset._id,
            asset.hostname,
            assessmentId,
            result.source,
            result.findings,
            false,
          );
          assetFindings.created += stats.created;
          assetFindings.updated += stats.updated;
          assetFindings.resolved += stats.resolved;
          for (const [severity, count] of Object.entries(stats.bySeverity)) {
            totals.findingsBySeverity[severity] = (totals.findingsBySeverity[severity] ?? 0) + count;
          }
        } else if (result.status === 'failed') {
          assetFailed = true;
          await Assessment.updateOne(
            { _id: assessmentId },
            { $push: { errors: { source: result.source, message: result.error?.slice(0, 800) ?? 'unknown failure', at: new Date() } } },
          );
          await recordIntegrationError(
            result.source.startsWith('wazuh') ? 'wazuh' : result.source,
            result.error?.slice(0, 500) ?? 'assessment source failed',
          );
        }
        return statsForApply(result);
      };

      const statsForApply = (result: ScannerResult) => ({ source: result.source, count: result.findings.length });

      if (sources.includes('wazuh-vulnerability') || sources.includes('wazuh-sca')) {
        if (!wazuhClient || !asset.agent?.id) {
          perSource.push({
            source: 'wazuh',
            status: 'skipped',
            findings: 0,
            error: wazuhClient ? 'Asset has no Wazuh agent id' : 'Wazuh is not configured',
            durationMs: 0,
          });
        } else {
          if (sources.includes('wazuh-vulnerability')) {
            if (wazuh.settings.vulnerabilityDetection === true) {
              await applyResult(await wazuhVulnerabilityFindings(wazuhClient, asset.agent.id, asset.hostname));
            } else {
              perSource.push({
                source: 'wazuh-vulnerability',
                status: 'skipped',
                findings: 0,
                error:
                  'Wazuh vulnerability-detection is disabled in this deployment; no vulnerability findings were fabricated',
                durationMs: 0,
              });
            }
          }
          if (sources.includes('wazuh-sca')) {
            const sca = await wazuhScaFindings(wazuhClient, asset.agent.id, asset.hostname);
            scaPolicies.push(...sca.policies);
            await applyResult(sca);
          }
        }
      }

      // OSV package scanning only needs the Wazuh syscollector package inventory,
      // so it must run even when the Wazuh SCA/vulnerability sources are not selected.
      if (sources.includes('osv')) {
        if (!wazuhClient || !asset.agent?.id) {
          osvStats.push({
            assetId: asset.assetId,
            hostname: asset.hostname,
            status: 'skipped',
            findings: 0,
            error: wazuhClient ? 'Asset has no Wazuh agent id' : 'Wazuh is not configured',
            metadata: null,
          });
        } else {
          const osv = await wazuhOsvFindings(wazuhClient, asset.agent.id, asset.hostname, asset.os as { platform?: string; version?: string; name?: string } | undefined);
          const osvFindingCount = osv.status === 'ok' ? osv.findings.length : 0;
          await applyResult(osv);
          osvStats.push({
            assetId: asset.assetId,
            hostname: asset.hostname,
            status: osv.status,
            findings: osvFindingCount,
            error: osv.error,
            metadata: (osv as ScannerResult & { metadata?: Record<string, unknown> }).metadata,
          });
        }
      }

      for (const { scanner, key } of scanners) {
        if (scannerBudget <= 0) {
          perSource.push({ source: scanner.id, status: 'skipped', findings: 0, error: 'Scanner asset budget exhausted for this run', durationMs: 0 });
          continue;
        }
        if (!executor) {
          perSource.push({ source: scanner.id, status: 'skipped', findings: 0, error: 'No execution adapter configured', durationMs: 0 });
          continue;
        }
        const resolvedScanner = await resolveIntegration(key);
        if (!resolvedScanner.enabled || !resolvedScanner.configured) {
          perSource.push({ source: scanner.id, status: 'skipped', findings: 0, error: `${scanner.id} is not enabled/configured`, durationMs: 0 });
          continue;
        }
        scannerBudget -= 1;
        const result = await runScanner(scanner, key, { assetId: asset.assetId, hostname: asset.hostname, ip: asset.ip ?? undefined, os: asset.os as Record<string, unknown> | undefined }, executor);
        await applyResult(result);
      }

      // Asset-level summaries from the finding store, not from the current page of results.
      const [vulnCounts, scaCounts] = await Promise.all([
        Finding.aggregate([
          { $match: { assetId: asset.assetId, source: { $in: ['wazuh-vulnerability', 'osv'] }, status: { $in: ['open', 'reopened', 'acknowledged', 'remediation_pending'] } } },
          { $group: { _id: '$severity', count: { $sum: 1 } } },
        ]),
        Finding.find({ assetId: asset.assetId, source: 'wazuh-sca', category: 'baseline', status: { $in: ['open', 'reopened'] } }).limit(5).lean(),
      ]);
      const vulnSummary = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
      for (const entry of vulnCounts) {
        const severity = String(entry._id) as keyof typeof vulnSummary;
        if (severity in vulnSummary && severity !== 'total') vulnSummary[severity] = entry.count;
        vulnSummary.total += entry.count;
      }
      const scorePolicy = scaPolicies[0];
      await Asset.updateOne(
        { assetId: asset.assetId },
        {
          $set: {
            vulnSummary: { ...vulnSummary, lastScanAt: new Date() },
            ...(scaPolicies.length > 0
              ? {
                  scaSummary: {
                    score: scorePolicy?.score,
                    policies: scaPolicies.map((policy) => ({
                      policyId: policy.policyId,
                      name: policy.name,
                      score: policy.score,
                      pass: policy.pass,
                      fail: policy.fail,
                      total: policy.total,
                      lastScanAt: new Date(),
                    })),
                    lastScanAt: new Date(),
                  },
                }
              : {}),
            'monitoring.scaEnabled': scaPolicies.length > 0,
            'monitoring.lastSeenAt': new Date(),
          },
        },
      );

      if (assetFailed) totals.assetsFailed += 1;
      else totals.assetsScanned += 1;
      totals.findingsCreated += assetFindings.created;
      totals.findingsUpdated += assetFindings.updated;
      totals.findingsResolved += assetFindings.resolved;
      if (perSource.some((entry) => entry.status === 'failed' || entry.status === 'skipped')) hadPartialFailure = true;

      await Assessment.updateOne(
        { _id: assessmentId },
        {
          $push: {
            assets: {
              assetId: asset.assetId,
              hostname: asset.hostname,
              status: assetFailed ? 'partial' : 'ok',
              findingsCreated: assetFindings.created,
              findingsUpdated: assetFindings.updated,
              findingsResolved: assetFindings.resolved,
              sources: perSource,
            },
          },
        },
      );
      // `scaCounts` is intentionally queried for future policy-level findings; keep the
      // reference explicit so it is not mistaken for unused evidence.
      void scaCounts;
    });

    const status = totals.assetsFailed > 0 && totals.assetsScanned === 0 ? 'failed' : hadPartialFailure ? 'partial' : 'completed';
    await Assessment.updateOne(
      { _id: assessmentId },
      {
        $set: {
          status,
          finishedAt: new Date(),
          durationMs: Date.now() - started,
          stats: { ...totals, osv: osvStats },
        },
      },
    );

    const wfe = await WorkflowExecution.create({
      executionId: randomId('wf'),
      provider: 'tracecat',
      workflowKey: 'proactive-assessment',
      trigger: options.trigger ?? 'manual',
      status: status === 'failed' ? 'failed' : 'succeeded',
      relatedType: 'assessment',
      relatedId: assessmentId,
      startedAt: new Date(started),
      finishedAt: new Date(),
      durationMs: Date.now() - started,
      output: totals,
    });
    void wfe;

    await recordAudit({
      action: 'assessments.completed',
      actor: { type: 'system', label: 'assessment-runner' },
      resource: { type: 'assessment', id: assessmentId },
      outcome: status === 'completed' ? 'success' : 'failure',
      details: { status, ...totals },
    });

    if (config.ai.autoAnalyze) {
      const candidates = await Finding.find({
        status: { $in: ['open', 'reopened'] },
        severity: { $in: ['critical', 'high'] },
        aiAnalysisId: { $exists: false },
      })
        .sort({ lastDetectedAt: -1 })
        .limit(5)
        .lean();
      if (candidates.length > 0) {
        const { analyzeFinding } = await import('./aiService.js');
        for (const finding of candidates) {
          await analyzeFinding(String(finding._id), { userId: undefined, email: 'system', role: 'system', label: 'auto-analysis' }).catch((err) =>
            logger.warn({ err, finding: String(finding._id) }, 'automatic AI analysis failed'),
          );
        }
      }
    }
  } catch (err) {
    logger.error({ err, assessmentId }, 'assessment failed');
    await Assessment.updateOne(
      { _id: assessmentId },
      {
        $set: { status: 'failed', finishedAt: new Date(), durationMs: Date.now() - started },
        $push: { errors: { source: 'runner', message: (err as Error).message.slice(0, 800), at: new Date() } },
      },
    );
    await recordAudit({
      action: 'assessments.failed',
      actor: { type: 'system', label: 'assessment-runner' },
      resource: { type: 'assessment', id: assessmentId },
      outcome: 'failure',
      details: { error: (err as Error).message },
    });
  } finally {
    activeRuns.delete(assessmentId);
  }
}

export async function verifyFindingByReassessment(findingId: string): Promise<{ resolved: boolean; status: string; message: string }> {
  const finding = await Finding.findById(findingId);
  if (!finding) throw errors.notFound('Finding not found');
  if (!['wazuh-vulnerability', 'wazuh-sca', 'lynis', 'openscap'].includes(finding.source)) {
    throw errors.conflict('This finding source cannot be re-assessed automatically');
  }
  const started = Date.now();
  const resolved = await resolveIntegration('wazuh');
  const scannerResolved = await resolveIntegration(finding.source === 'lynis' || finding.source === 'openscap' ? finding.source : 'wazuh');
  if (finding.source.startsWith('wazuh')) {
    if (!resolved.enabled || !resolved.configured) throw errors.conflict('Wazuh is not configured');
    const client = new WazuhClient(resolved);
    const asset = await Asset.findOne({ assetId: finding.assetId }).lean();
    if (!asset?.agent?.id) throw errors.conflict('Asset has no Wazuh agent id');
    const result =
      finding.source === 'wazuh-vulnerability'
        ? await wazuhVulnerabilityFindings(client, asset.agent.id, asset.hostname)
        : await wazuhScaFindings(client, asset.agent.id, asset.hostname);
    if (result.status !== 'ok') throw errors.unavailable('wazuh', result.error ?? 'verification scan failed');
    const fingerprint = fingerprintFor(
      finding.source,
      finding.assetId,
      (result.findings.find((entry) => fingerprintFor(finding.source, finding.assetId, entry) === finding.fingerprint) ?? {
        source: finding.source,
        category: finding.category,
        title: finding.title,
        description: '',
        severity: finding.severity,
        evidence: [],
        confidence: 0,
        fingerprintKey: '',
      }) as RawFinding,
    );
    const stillPresent = result.findings.some((entry) => {
      const fp = fingerprintFor(finding.source, finding.assetId, entry);
      return fp === finding.fingerprint;
    });
    const isResolved = !stillPresent;
    finding.status = isResolved ? 'resolved' : 'reopened';
    finding.verification = {
      method: 'reassessment',
      lastVerifiedAt: new Date(),
      result: isResolved ? 'verified' : 'failed',
      details: { scannedAt: new Date(), artifactsEvaluated: result.findings.length, fingerprint, durationMs: Date.now() - started },
    };
    if (isResolved) finding.resolvedAt = new Date();
    await finding.save();
    await recordAudit({
      action: 'findings.verification',
      actor: { type: 'system', label: 'verification' },
      resource: { type: 'finding', id: findingId },
      outcome: isResolved ? 'success' : 'failure',
      details: finding.verification,
    });
    return { resolved: isResolved, status: finding.status, message: isResolved ? 'Finding is no longer reported by reassessment' : 'Finding is still reported by reassessment' };
  }

  if (!scannerResolved.enabled || !scannerResolved.configured) throw errors.conflict(`${finding.source} is not configured`);
  const executorResolved = await resolveIntegration('executor');
  if (!executorResolved.configured) throw errors.conflict('Execution adapter is not configured');
  const asset = await Asset.findOne({ assetId: finding.assetId }).lean();
  if (!asset) throw errors.notFound('Asset not found');
  const scanner = finding.source === 'lynis' ? new LynisScanner() : new OpenScapScanner();
  const result = await runScanner(
    scanner,
    finding.source,
    { assetId: asset.assetId, hostname: asset.hostname, ip: asset.ip ?? undefined, os: asset.os as Record<string, unknown> | undefined },
    createExecutor(executorResolved),
  );
  if (result.status !== 'ok') throw errors.unavailable(finding.source, result.error ?? 'verification scan failed');
  const stillPresent = result.findings.some((entry) => fingerprintFor(finding.source, finding.assetId, entry) === finding.fingerprint);
  finding.status = stillPresent ? 'reopened' : 'resolved';
  finding.verification = {
    method: 'reassessment',
    lastVerifiedAt: new Date(),
    result: stillPresent ? 'failed' : 'verified',
    details: { artifactsEvaluated: result.findings.length, durationMs: Date.now() - started },
  };
  if (!stillPresent) finding.resolvedAt = new Date();
  await finding.save();
  return { resolved: !stillPresent, status: finding.status, message: stillPresent ? 'Finding is still reported by reassessment' : 'Finding is no longer reported by reassessment' };
}
