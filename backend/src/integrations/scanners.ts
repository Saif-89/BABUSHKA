import crypto from 'node:crypto';
import { XMLParser } from 'fast-xml-parser';
import type { RemoteExecutor } from './executor';
import { redactString, sanitizeText, truncate } from '../utils/redact';

export interface ScanAsset {
  assetId: string;
  hostname: string;
  ip?: string;
  os?: { name?: string; version?: string; platform?: string };
}

export interface RawFinding {
  source: string;
  category:
    | 'os_update'
    | 'vulnerability'
    | 'configuration'
    | 'ssh'
    | 'auth_policy'
    | 'privileges'
    | 'services'
    | 'firewall'
    | 'ports'
    | 'logging'
    | 'monitoring'
    | 'fim'
    | 'docker'
    | 'baseline';
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  evidence: Array<{ source: string; description?: string; observed?: unknown; expected?: unknown; reference?: string; collectedAt?: Date }>;
  cve?: string;
  controlRef?: string;
  benchmark?: string;
  expected?: string;
  observed?: string;
  remediation?: string;
  confidence: number;
  fingerprintKey: string;
  tags?: string[];
}

export interface ScannerResult {
  source: string;
  status: 'ok' | 'skipped' | 'failed';
  findings: RawFinding[];
  error?: string;
  durationMs: number;
  metadata?: Record<string, unknown>;
}

export interface ScannerContext {
  asset: ScanAsset;
  executor: RemoteExecutor;
  settings: Record<string, unknown>;
  secrets: Record<string, string>;
}

export interface ScannerAdapter {
  readonly id: string;
  isEnabled(settings: Record<string, unknown>): boolean;
  isConfigured(settings: Record<string, unknown>, executor: RemoteExecutor): boolean;
  scan(context: ScannerContext): Promise<ScannerResult>;
}

const SAFE_PATH_RE = /^[A-Za-z0-9_./-]+$/;
const SAFE_PROFILE_RE = /^[A-Za-z0-9_.-]+$/;

function hashKey(...parts: string[]): string {
  return crypto.createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 32);
}

function severityFromKeywords(text: string): 'critical' | 'high' | 'medium' | 'low' | 'informational' {
  const lower = text.toLowerCase();
  if (/(no firewall|firewall is not|root login|empty password|no password|passwordless|telnet|world writable|no authentication)/.test(lower)) {
    return 'high';
  }
  if (/(ssh|authentication|permission|sudo|docker|kernel|update|patch|logging|audit)/.test(lower)) return 'medium';
  if (/(suggestion|consider|hardening|recommend)/.test(lower)) return 'low';
  return 'informational';
}

function categorize(text: string): RawFinding['category'] {
  const lower = text.toLowerCase();
  if (/(ssh|sshd)/.test(lower)) return 'ssh';
  if (/(password|pam|authentication|login|account lock)/.test(lower)) return 'auth_policy';
  if (/(sudo|privilege|root|permission|world writable|ownership)/.test(lower)) return 'privileges';
  if (/(firewall|iptables|nftables|ufw)/.test(lower)) return 'firewall';
  if (/(docker|container)/.test(lower)) return 'docker';
  if (/(logging|syslog|auditd|logrotate)/.test(lower)) return 'logging';
  if (/(update|patch|outdated|package)/.test(lower)) return 'os_update';
  if (/(service|daemon|port|listen)/.test(lower)) return 'services';
  if (/(file integrity|fim|checksum)/.test(lower)) return 'fim';
  if (/(monitor|agent|wazuh)/.test(lower)) return 'monitoring';
  if (/(baseline|compliance|cis|stig|policy)/.test(lower)) return 'baseline';
  return 'configuration';
}

export function categorizeText(text: string): RawFinding['category'] {
  return categorize(text);
}

export function severityForText(text: string): RawFinding['severity'] {
  return severityFromKeywords(text);
}

export class LynisScanner implements ScannerAdapter {
  readonly id = 'lynis';

  isEnabled(settings: Record<string, unknown>): boolean {
    return settings.enabled !== false;
  }

  isConfigured(settings: Record<string, unknown>, executor: RemoteExecutor): boolean {
    const binary = typeof settings.binary === 'string' ? settings.binary : '/usr/local/bin/lynis';
    return executor.isConfigured() && SAFE_PATH_RE.test(binary);
  }

  async scan(context: ScannerContext): Promise<ScannerResult> {
    const started = Date.now();
    const binary = typeof context.settings.binary === 'string' ? context.settings.binary : '/usr/local/bin/lynis';
    if (!SAFE_PATH_RE.test(binary)) {
      return { source: this.id, status: 'failed', findings: [], error: 'Unsafe Lynis binary path in configuration', durationMs: 0 };
    }
    const host = context.asset.ip || context.asset.hostname;
    const reportPath = '/var/log/lynis-report.dat';
    const command = [
      'set -o pipefail',
      `BIN='${binary}'`,
      'if [ ! -x "$BIN" ]; then BIN=$(command -v lynis || true); fi',
      'if [ -z "$BIN" ]; then echo "BABUSHKA_ERROR:lynis-not-installed" >&2; exit 127; fi',
      '"$BIN" audit system --quick --quiet --no-colors >/tmp/babushka-lynis.out 2>&1 || true',
      `if [ ! -r '${reportPath}' ]; then echo "BABUSHKA_ERROR:report-missing" >&2; exit 126; fi`,
      `cat '${reportPath}'`,
    ].join('\n');

    const result = await context.executor.runFixedCommand(host, command, 600);
    if (result.exitCode !== 0 && !result.stdout.includes('hardening_index=')) {
      const reason = result.stderr.trim().split('\n').slice(-1)[0] || `exit code ${String(result.exitCode)}`;
      return {
        source: this.id,
        status: 'failed',
        findings: [],
        error: `Lynis execution failed on ${context.asset.hostname}: ${truncate(reason, 400)}`,
        durationMs: Date.now() - started,
      };
    }

    const report = result.stdout;
    const data: Record<string, string> = {};
    const warnings: Array<{ id?: string; text: string }> = [];
    const suggestions: Array<{ id?: string; text: string }> = [];

    for (const line of report.split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq < 0) continue;
      const key = line.slice(0, eq);
      const value = line.slice(eq + 1);
      if (key === 'warning[]') warnings.push(parseLynisEntry(value));
      else if (key === 'suggestion[]') suggestions.push(parseLynisEntry(value));
      else if (!key.endsWith('[]')) data[key] = value;
    }

    const findings: RawFinding[] = [];
    const hardening = Number.parseInt(data.hardening_index ?? '', 10);
    const addFinding = (entry: { id?: string; text: string }, kind: 'warning' | 'suggestion') => {
      const text = sanitizeText(redactString(entry.text), 2000);
      const controlRef = entry.id ? `LYNIS:${entry.id}` : undefined;
      const category = categorize(text);
      const severity = kind === 'warning' ? severityFromKeywords(text) : 'low';
      findings.push({
        source: this.id,
        category,
        title: text.split('|')[0].slice(0, 240),
        description: text,
        severity,
        evidence: [
          {
            source: 'lynis',
            description: `Lynis ${kind}`,
            observed: text,
            reference: controlRef,
            collectedAt: new Date(),
          },
        ],
        controlRef,
        benchmark: `Lynis hardening index ${Number.isFinite(hardening) ? hardening : 'unknown'}`,
        remediation: text.split('|')[2] ?? undefined,
        expected: 'Host hardening meets the Lynis baseline for this control',
        observed: text,
        confidence: kind === 'warning' ? 0.85 : 0.7,
        fingerprintKey: hashKey(context.asset.assetId, 'lynis', controlRef ?? text.slice(0, 120)),
        tags: ['lynis', kind],
      });
    };
    warnings.forEach((entry) => addFinding(entry, 'warning'));
    suggestions.forEach((entry) => addFinding(entry, 'suggestion'));

    if (Number.isFinite(hardening) && hardening < 50) {
      findings.push({
        source: this.id,
        category: 'baseline',
        title: `Low Lynis hardening index (${hardening}/100)`,
        description: `The host hardening index is ${hardening}, below the 50/100 threshold used by Babushka.`,
        severity: 'medium',
        evidence: [{ source: 'lynis', observed: { hardening_index: hardening }, collectedAt: new Date() }],
        controlRef: 'LYNIS:HARDENING_INDEX',
        expected: 'Hardening index >= 50',
        observed: String(hardening),
        remediation: 'Review Lynis warnings and suggestions, then remediate the highest-risk controls.',
        confidence: 0.9,
        fingerprintKey: hashKey(context.asset.assetId, 'lynis', 'hardening-index'),
        tags: ['lynis', 'baseline'],
      });
    }

    return {
      source: this.id,
      status: 'ok',
      findings,
      durationMs: Date.now() - started,
      metadata: {
        hardeningIndex: Number.isFinite(hardening) ? hardening : undefined,
        warnings: warnings.length,
        suggestions: suggestions.length,
      },
    };
  }
}

function parseLynisEntry(value: string): { id?: string; text: string } {
  const parts = value.split('|').map((part) => part.trim());
  const first = parts[0] ?? '';
  if (/^[A-Z][A-Z0-9-]{2,}$/.test(first)) {
    return { id: first, text: parts.slice(1).join(' | ') || first };
  }
  return { text: parts.join(' | ') };
}

interface OscapRuleResult {
  id: string;
  result: string;
  severity?: string;
  title?: string;
  description?: string;
  rationale?: string;
  fixtext?: string;
  ident?: string[];
  references?: string[];
}

export class OpenScapScanner implements ScannerAdapter {
  readonly id = 'openscap';

  isEnabled(settings: Record<string, unknown>): boolean {
    return settings.enabled !== false;
  }

  isConfigured(settings: Record<string, unknown>, executor: RemoteExecutor): boolean {
    const binary = typeof settings.binary === 'string' ? settings.binary : '/usr/bin/oscap';
    const datastream = typeof settings.datastream === 'string' ? settings.datastream : '';
    const profile = typeof settings.profile === 'string' ? settings.profile : '';
    return executor.isConfigured() && SAFE_PATH_RE.test(binary) && SAFE_PATH_RE.test(datastream) && SAFE_PROFILE_RE.test(profile);
  }

  async scan(context: ScannerContext): Promise<ScannerResult> {
    const started = Date.now();
    const binary = typeof context.settings.binary === 'string' ? context.settings.binary : '/usr/bin/oscap';
    const datastream = typeof context.settings.datastream === 'string' ? context.settings.datastream : '';
    const profile = typeof context.settings.profile === 'string' ? context.settings.profile : '';
    if (![binary, datastream].every((value) => SAFE_PATH_RE.test(value)) || !SAFE_PROFILE_RE.test(profile)) {
      return { source: this.id, status: 'failed', findings: [], error: 'Unsafe OpenSCAP configuration', durationMs: 0 };
    }
    const host = context.asset.ip || context.asset.hostname;
    const resultsPath = `/tmp/babushka-oscap-${crypto.randomUUID()}.xml`;
    const command = [
      'set -o pipefail',
      `if [ ! -x '${binary}' ]; then echo "BABUSHKA_ERROR:oscap-not-installed" >&2; exit 127; fi`,
      `if [ ! -r '${datastream}' ]; then echo "BABUSHKA_ERROR:datastream-missing" >&2; exit 126; fi`,
      `'${binary}' xccdf eval --profile '${profile}' --results '${resultsPath}' '${datastream}' >/tmp/babushka-oscap.out 2>&1 || true`,
      `if [ ! -r '${resultsPath}' ]; then echo "BABUSHKA_ERROR:results-missing" >&2; cat /tmp/babushka-oscap.out >&2; exit 125; fi`,
      `cat '${resultsPath}'`,
      `rm -f '${resultsPath}'`,
    ].join('\n');

    const result = await context.executor.runFixedCommand(host, command, 1800);
    if (!result.stdout.includes('<Benchmark') && !result.stdout.includes('<benchmark')) {
      return {
        source: this.id,
        status: 'failed',
        findings: [],
        error: `OpenSCAP produced no XCCDF results on ${context.asset.hostname}: ${truncate(result.stderr.trim().split('\n').slice(-1)[0] ?? '', 400)}`,
        durationMs: Date.now() - started,
      };
    }

    let rules: OscapRuleResult[];
    try {
      rules = parseOscapResults(result.stdout);
    } catch (err) {
      return { source: this.id, status: 'failed', findings: [], error: `OpenSCAP XML parse failed: ${(err as Error).message}`, durationMs: Date.now() - started };
    }

    const findings: RawFinding[] = [];
    for (const rule of rules) {
      const title = sanitizeText(rule.title ?? rule.id, 300);
      const categorySource = `${rule.id} ${title}`;
      findings.push({
        source: this.id,
        category: categorize(categorySource),
        title: `${title}`.slice(0, 300),
        description: sanitizeText(rule.description ?? rule.rationale ?? title, 4000),
        severity:
          rule.severity === 'high' || rule.severity === 'critical'
            ? 'high'
            : rule.severity === 'medium'
              ? 'medium'
              : rule.severity === 'low'
                ? 'low'
                : 'informational',
        evidence: [
          {
            source: 'openscap',
            description: `XCCDF rule result: ${rule.result}`,
            observed: { result: rule.result, severity: rule.severity, identifiers: rule.ident },
            reference: rule.id,
            collectedAt: new Date(),
          },
        ],
        controlRef: rule.id,
        benchmark: profile,
        expected: 'Rule passes the selected XCCDF profile',
        observed: `Rule result: ${rule.result}`,
        remediation: rule.fixtext ? sanitizeText(stripTags(rule.fixtext), 4000) : undefined,
        confidence: 0.9,
        fingerprintKey: hashKey(context.asset.assetId, 'openscap', rule.id),
        tags: ['openscap', profile],
      });
    }

    return {
      source: this.id,
      status: 'ok',
      findings,
      durationMs: Date.now() - started,
      metadata: { profile, evaluated: rules.length },
    };
  }
}

function stripTags(value: string): string {
  return value.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

export function parseOscapResults(xml: string): OscapRuleResult[] {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    textNodeName: '#text',
    isArray: (name) => ['rule-result', 'ident', 'reference', 'fix', 'check'].includes(name),
  });
  const doc = parser.parse(xml);
  const benchmark = doc.Benchmark ?? doc.benchmark;
  if (!benchmark) throw new Error('No Benchmark element found');
  const testResult = firstOf(benchmark['test-result'] ?? benchmark.TestResult ?? benchmark.results);
  const ruleResults = collectRuleResults(benchmark).length > 0 ? collectRuleResults(benchmark) : collectRuleResults(testResult);
  const definitions = indexRuleDefinitions(benchmark);
  const output: OscapRuleResult[] = [];
  for (const entry of ruleResults) {
    const id = String(entry['@_id'] ?? '');
    const resultValue = String(entry['@_result'] ?? entry.result ?? '').toLowerCase();
    if (!id || !['fail', 'error', 'unknown'].includes(resultValue)) continue;
    const definition = definitions.get(id);
    const severity = String(entry['@_severity'] ?? definition?.severity ?? '').toLowerCase();
    output.push({
      id,
      result: resultValue,
      severity,
      title: extractText(definition?.title) ?? extractText(entry.title) ?? id,
      description: extractText(definition?.description) ?? extractText(entry.description),
      rationale: extractText(definition?.rationale),
      fixtext: extractText(definition?.fixtext ?? entry.fixtext),
      ident: extractList(definition?.ident ?? entry.ident).map((item) =>
        typeof item === 'object' && item !== null ? String((item as Record<string, unknown>)['#text'] ?? '') : String(item),
      ),
    });
  }
  return output;
}

function collectRuleResults(node: unknown): Array<Record<string, unknown>> {
  if (!node || typeof node !== 'object') return [];
  const output: Array<Record<string, unknown>> = [];
  const visit = (value: unknown) => {
    if (Array.isArray(value)) {
      value.forEach(visit);
      return;
    }
    if (!value || typeof value !== 'object') return;
    const record = value as Record<string, unknown>;
    if ('@_id' in record && ('@_result' in record || 'result' in record) && String(record['@_id']).includes('xccdf')) {
      output.push(record);
    }
    for (const child of Object.values(record)) visit(child);
  };
  visit(node);
  return output;
}

function indexRuleDefinitions(benchmark: Record<string, unknown>) {
  const map = new Map<string, Record<string, unknown>>();
  const visit = (value: unknown) => {
    if (Array.isArray(value)) {
      value.forEach(visit);
      return;
    }
    if (!value || typeof value !== 'object') return;
    const record = value as Record<string, unknown>;
    if (record['@_id'] && (record.title || record.description) && !('@_result' in record)) {
      const id = String(record['@_id']);
      if (id.includes('xccdf')) map.set(id, record);
    }
    for (const child of Object.values(record)) visit(child);
  };
  visit(benchmark);
  return map;
}

function firstOf(value: unknown): Record<string, unknown> | undefined {
  if (Array.isArray(value)) return value[0] as Record<string, unknown> | undefined;
  if (value && typeof value === 'object') return value as Record<string, unknown>;
  return undefined;
}

function extractText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const text = record['#text'];
    if (typeof text === 'string') return text;
  }
  return undefined;
}

function extractList(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (value === undefined || value === null) return [];
  return [value];
}

export const scannerAdapters: ScannerAdapter[] = [new LynisScanner(), new OpenScapScanner()];
