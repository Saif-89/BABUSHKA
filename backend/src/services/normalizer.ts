import crypto from 'node:crypto';
import net from 'node:net';
import { errors } from '../core/errors';
import {
  dedupeObservables,
  extractDomainsFromUrls,
  extractUrls,
  ipVersion,
  normalizeObservableValue,
  type Observable,
  type ObservableType,
} from '../utils/network';
import type { EventType, Severity } from '../models/alerts';

export type AlertSource = 'wazuh' | 'suricata' | 'fail2ban' | 'generic';

export interface NormalizedAlert {
  eventId: string;
  source: AlertSource;
  sourceEventId?: string;
  eventType: EventType;
  severity: Severity;
  level?: number;
  timestamp: Date;
  rule: {
    id?: string;
    description?: string;
    groups: string[];
    mitre: { ids: string[]; tactics: string[]; techniques: string[] };
  };
  asset: { assetId?: string; agentId?: string; hostname?: string; ip?: string };
  observables: Observable[];
  evidence: Record<string, unknown>;
  rawReference?: string;
  tags: string[];
  isTest: boolean;
}

export interface NormalizeOptions {
  isTest?: boolean;
  receivedAt?: Date;
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function num(value: unknown): number | undefined {
  const parsed = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function obj(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function list(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String).filter(Boolean);
  if (typeof value === 'string' && value.trim()) {
    return value
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean);
  }
  return [];
}

/** Wazuh timestamps use +0000 rather than +00:00, which Date cannot always parse. */
export function parseWazuhTimestamp(value: unknown, fallback: Date): Date {
  if (typeof value === 'string') {
    const withColon = value.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
    const parsed = new Date(withColon);
    if (Number.isFinite(parsed.getTime())) return parsed;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    const parsed = new Date(value > 1e12 ? value : value * 1000);
    if (Number.isFinite(parsed.getTime())) return parsed;
  }
  return fallback;
}

export function severityFromLevel(level: number | undefined): Severity {
  if (level === undefined) return 'informational';
  if (level >= 15) return 'critical';
  if (level >= 12) return 'high';
  if (level >= 8) return 'medium';
  if (level >= 5) return 'low';
  return 'informational';
}

export function classifyWazuhEvent(groups: string[], ruleId: string | undefined, description: string): EventType {
  const lower = `${groups.join(' ')} ${description}`.toLowerCase();
  if (
    groups.includes('authentication_failures') ||
    groups.includes('authentication_failed') ||
    ['5760', '5763', '5503', '5551', '5710', '5712'].includes(ruleId ?? '')
  ) {
    if (groups.includes('authentication_failed') || /brute|multiple failed|repeated/.test(lower) || ['5763', '5551'].includes(ruleId ?? '')) {
      return 'brute_force';
    }
    return 'authentication_failure';
  }
  if (groups.includes('authentication_success') || ['5715', '5716'].includes(ruleId ?? '')) return 'authentication_success';
  if (/useradd|userdel|usermod|groupadd|groupdel|new user|new group|added to group/.test(lower) || ['5901', '5902', '5903', '2961', '2962'].includes(ruleId ?? '')) {
    return 'user_management';
  }
  if (/sudo|privilege|root/.test(lower) && /sudo|privilege/.test(lower)) return 'privilege_escalation';
  if (groups.includes('syscheck') || /integrity|checksum|file added|file modified|file deleted/.test(lower)) return 'file_integrity';
  if (groups.includes('rootcheck') || /rootkit|malware|virus|trojan/.test(lower)) return 'malware';
  if (groups.includes('ids') || groups.includes('suricata') || /suricata|ids|network/.test(lower)) return 'network';
  if (groups.includes('web') || /sql injection|xss|web attack|http attack/.test(lower)) return 'web_attack';
  if (groups.includes('vulnerability') || /cve-|vulnerab/.test(lower)) return 'vulnerability';
  if (groups.includes('sca') || /configuration assessment|policy/.test(lower)) return 'configuration';
  if (groups.includes('agent') || /agent disconnected|agent removed|monitoring/.test(lower)) return 'monitoring';
  if (groups.includes('attack') || groups.includes('attack_signature')) return 'network';
  return 'system';
}

function addIp(observables: Observable[], value: unknown, field: string): void {
  const raw = str(value);
  if (!raw) return;
  const version = ipVersion(raw);
  if (!version) return;
  observables.push({ type: version, value: normalizeObservableValue(version, raw), field });
}

function addHash(observables: Observable[], value: unknown, field: string): void {
  const raw = str(value);
  if (!raw) return;
  if (/^[a-f0-9]{64}$/i.test(raw)) observables.push({ type: 'sha256', value: raw.toLowerCase(), field });
  else if (/^[a-f0-9]{40}$/i.test(raw)) observables.push({ type: 'sha1', value: raw.toLowerCase(), field });
  else if (/^[a-f0-9]{32}$/i.test(raw)) observables.push({ type: 'md5', value: raw.toLowerCase(), field });
}

function addUrl(observables: Observable[], value: unknown, field: string): void {
  const raw = str(value);
  if (!raw) return;
  try {
    const parsed = new URL(raw);
    if (!['http:', 'https:'].includes(parsed.protocol)) return;
    observables.push({ type: 'url', value: parsed.toString(), field });
    for (const domain of extractDomainsFromUrls([parsed.toString()])) {
      observables.push({ type: 'domain', value: domain, field: `${field}.host` });
    }
  } catch {
    /* not a URL */
  }
}

function addDomain(observables: Observable[], value: unknown, field: string): void {
  const raw = str(value)?.toLowerCase().replace(/\.$/, '');
  if (!raw || raw.length > 253) return;
  if (!/^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(raw)) return;
  if (net.isIP(raw)) return;
  observables.push({ type: 'domain', value: raw, field });
}

function stableHash(value: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function safeDate(value: unknown, fallback: Date): Date {
  if (typeof value === 'string' || typeof value === 'number') {
    const parsed = new Date(value);
    if (Number.isFinite(parsed.getTime())) return parsed;
  }
  return fallback;
}

// ------------------------------------------------------------------ Wazuh

export function normalizeWazuh(payload: unknown, options: NormalizeOptions = {}): NormalizedAlert {
  const receivedAt = options.receivedAt ?? new Date();
  const wrapper = obj(payload);
  if (!wrapper) throw errors.badRequest('Wazuh payload must be a JSON object');
  const alert = obj(wrapper.all_fields) ?? obj(wrapper.alert) ?? wrapper;
  if (!alert) throw errors.badRequest('Wazuh alert has no alert object');

  const rule = obj(alert.rule) ?? {};
  const ruleId = str(rule.id) ?? str(wrapper.rule_id);
  const description = str(rule.description) ?? str(wrapper.title) ?? str(wrapper.text) ?? 'Wazuh alert';
  if (!ruleId && !str(alert.id) && !str(alert.full_log)) {
    throw errors.badRequest('Wazuh alert is missing rule id, alert id and log content');
  }
  const rawLevel = num(rule.level) ?? num(wrapper.severity) ?? 0;
  const level = Math.max(0, Math.min(20, rawLevel));
  const timestamp = parseWazuhTimestamp(alert.timestamp ?? wrapper.timestamp, receivedAt);
  const agent = obj(alert.agent) ?? {};
  const data = obj(alert.data) ?? {};
  const decoder = obj(alert.decoder) ?? {};
  const location = str(alert.location);
  const fullLog = str(alert.full_log) ?? str(wrapper.text);
  const mitre = obj(rule.mitre) ?? {};
  const groups = list(rule.groups);

  const sourceEventId = str(alert.id) ?? str(wrapper.id);
  const eventId = sourceEventId ? `wazuh:${sourceEventId}` : `wazuh:${stableHash({ timestamp: timestamp.toISOString(), ruleId, fullLog, agent: agent.id }).slice(0, 32)}`;

  const observables: Observable[] = [];
  addIp(observables, data.srcip ?? data.src_ip ?? data.source_ip, 'data.srcip');
  addIp(observables, data.dstip ?? data.dst_ip ?? data.dest_ip, 'data.dstip');
  addIp(observables, data.ip ?? data.src_ip, 'data.ip');
  addUrl(observables, data.url ?? data.http_url, 'data.url');
  addDomain(observables, data.domain ?? data.hostname, 'data.domain');
  addHash(observables, data.sha256 ?? data.hash ?? data.md5 ?? data.sha1, 'data.hash');
  for (const url of extractUrls(fullLog ?? '').slice(0, 5)) addUrl(observables, url, 'full_log.url');

  const eventType = classifyWazuhEvent(groups, ruleId, description);
  const agentId = str(agent.id);

  return {
    eventId,
    source: 'wazuh',
    sourceEventId,
    eventType,
    severity: severityFromLevel(level),
    level,
    timestamp,
    rule: {
      id: ruleId,
      description,
      groups,
      mitre: {
        ids: list(mitre.id),
        tactics: list(mitre.tactic),
        techniques: list(mitre.technique),
      },
    },
    asset: {
      assetId: agentId ? `wazuh:${agentId}` : undefined,
      agentId,
      hostname: str(agent.name) ?? str(agent.id),
      ip: str(agent.ip),
    },
    observables: dedupeObservables(observables),
    evidence: {
      source: 'wazuh',
      rule: { id: ruleId, level, description, groups },
      agent: { id: agentId, name: str(agent.name), ip: str(agent.ip) },
      data,
      decoder: { name: str(decoder.name), parent: str(decoder.parent) },
      location,
      fullLog: fullLog ? fullLog.slice(0, 8000) : undefined,
      manager: obj(alert.manager),
      mitre: { ids: list(mitre.id), tactics: list(mitre.tactic), techniques: list(mitre.technique) },
      timestamp: timestamp.toISOString(),
    },
    rawReference: sourceEventId ? `wazuh-alert:${sourceEventId}` : undefined,
    tags: [...new Set([...groups.filter(Boolean), ...(options.isTest ? ['test'] : [])])].slice(0, 20),
    isTest: Boolean(options.isTest),
  };
}

// ---------------------------------------------------------------- Suricata

export function normalizeSuricata(payload: unknown, options: NormalizeOptions = {}): NormalizedAlert {
  const receivedAt = options.receivedAt ?? new Date();
  const event = obj(payload);
  if (!event) throw errors.badRequest('Suricata payload must be a JSON object');
  const alert = obj(event.alert);
  if (!alert || !str(alert.signature)) throw errors.badRequest('Suricata event has no alert signature');
  const timestamp = safeDate(event.timestamp, receivedAt);
  const signatureId = str(alert.signature_id) ?? str(alert.signature);
  const flowId = str(event.flow_id) ?? stableHash({ timestamp: timestamp.toISOString(), src: event.src_ip, dst: event.dest_ip }).slice(0, 24);
  const severityNumber = num(alert.severity);
  const severity: Severity = severityNumber === 1 ? 'high' : severityNumber === 2 ? 'medium' : severityNumber === 3 ? 'low' : 'medium';
  const http = obj(event.http) ?? {};
  const dns = obj(event.dns) ?? {};
  const observables: Observable[] = [];
  addIp(observables, event.src_ip, 'src_ip');
  addIp(observables, event.dest_ip, 'dest_ip');
  addUrl(observables, http.url, 'http.url');
  addDomain(observables, http.hostname ?? dns.rrname, 'http.hostname');

  return {
    eventId: `suricata:${flowId}:${signatureId}`,
    source: 'suricata',
    sourceEventId: flowId,
    eventType: 'network',
    severity,
    level: severityNumber,
    timestamp,
    rule: {
      id: signatureId,
      description: str(alert.signature),
      groups: [String(alert.category ?? 'network'), 'suricata'],
      mitre: { ids: [], tactics: [], techniques: [] },
    },
    asset: {
      hostname: str(event.host) ?? 'network-sensor',
      ip: str(event.dest_ip),
    },
    observables: dedupeObservables(observables),
    evidence: {
      source: 'suricata',
      eventType: str(event.event_type),
      proto: str(event.proto),
      srcPort: num(event.src_port),
      destPort: num(event.dest_port),
      category: str(alert.category),
      action: str(alert.action),
      payloadPrintable: str(event.payload_printable)?.slice(0, 4000),
      http: http,
      dns: dns,
      communityId: str(event.community_id),
    },
    rawReference: `suricata:${flowId}`,
    tags: ['suricata', ...(options.isTest ? ['test'] : [])],
    isTest: Boolean(options.isTest),
  };
}

// ---------------------------------------------------------------- Fail2ban

export function normalizeFail2ban(payload: unknown, options: NormalizeOptions = {}): NormalizedAlert {
  const receivedAt = options.receivedAt ?? new Date();
  const event = obj(payload);
  if (!event) throw errors.badRequest('Fail2ban payload must be a JSON object');
  const jail = obj(event.jail) ?? {};
  const jailName = str(jail.name) ?? str(event.jail_name) ?? str(event.jail);
  const action = str(event.action) ?? str(event.event) ?? 'ban';
  const ip = str(event.ip) ?? str(event.matches)?.match(/\d{1,3}(?:\.\d{1,3}){3}/)?.[0];
  if (!jailName && !ip) throw errors.badRequest('Fail2ban payload is missing jail and IP');
  const timestamp = safeDate(event.timestamp ?? event.time, receivedAt);
  const host = str(event.hostname) ?? str(event.host) ?? str(event.agent_name) ?? 'unknown-host';
  const banned = !/unban|restore/i.test(action);
  const observables: Observable[] = [];
  addIp(observables, ip, 'ip');
  return {
    eventId: `fail2ban:${jailName ?? 'unknown'}:${ip ?? 'unknown'}:${timestamp.toISOString()}:${banned ? 'ban' : 'unban'}`,
    source: 'fail2ban',
    sourceEventId: str(event.id),
    eventType: banned ? 'authentication_failure' : 'authentication_success',
    severity: banned ? 'medium' : 'low',
    timestamp,
    rule: {
      id: jailName ? `fail2ban:${jailName}` : 'fail2ban',
      description: `Fail2ban ${banned ? 'banned' : 'unbanned'} ${ip ?? 'an address'} in jail ${jailName ?? 'unknown'}`,
      groups: ['fail2ban', 'authentication_failures'],
      mitre: { ids: banned ? ['T1110'] : [], tactics: banned ? ['Credential Access'] : [], techniques: banned ? ['Brute Force'] : [] },
    },
    asset: {
      hostname: host,
      ip: str(event.host_ip) ?? str(event.agent_ip),
    },
    observables: dedupeObservables(observables),
    evidence: {
      source: 'fail2ban',
      jail: jailName,
      action,
      matches: str(event.matches)?.slice(0, 4000),
      loglines: Array.isArray(event.loglines) ? event.loglines.slice(0, 20).map(String) : undefined,
    },
    rawReference: str(event.id),
    tags: ['fail2ban', ...(options.isTest ? ['test'] : [])],
    isTest: Boolean(options.isTest),
  };
}

// ---------------------------------------------------------------- Generic

export function normalizeGeneric(payload: unknown, options: NormalizeOptions = {}): NormalizedAlert {
  const receivedAt = options.receivedAt ?? new Date();
  const event = obj(payload);
  if (!event) throw errors.badRequest('Payload must be a JSON object');
  const title = str(event.title) ?? str(event.message) ?? str(event.description);
  if (!title) throw errors.badRequest('Generic event requires a title, message or description');
  const timestamp = safeDate(event.timestamp, receivedAt);
  const suppliedObservables = Array.isArray(event.observables) ? event.observables : [];
  const observables: Observable[] = [];
  for (const entry of suppliedObservables.slice(0, 50)) {
    const record = obj(entry);
    if (!record) continue;
    const type = str(record.type) as ObservableType | undefined;
    const value = str(record.value);
    if (!type || !value) continue;
    if (type === 'ipv4' || type === 'ipv6') addIp(observables, value, 'observables');
    else if (type === 'url') addUrl(observables, value, 'observables');
    else if (type === 'domain') addDomain(observables, value, 'observables');
    else if (type === 'sha256' || type === 'sha1' || type === 'md5') addHash(observables, value, 'observables');
  }
  addIp(observables, event.src_ip ?? event.srcip, 'src_ip');
  addIp(observables, event.dest_ip ?? event.dstip, 'dest_ip');
  addUrl(observables, event.url, 'url');
  addDomain(observables, event.domain, 'domain');
  const severityRaw = str(event.severity);
  const severity: Severity = ['critical', 'high', 'medium', 'low', 'informational'].includes(severityRaw ?? '')
    ? (severityRaw as Severity)
    : 'medium';
  const eventTypeRaw = str(event.event_type) as EventType | undefined;
  const eventType: EventType =
    eventTypeRaw && ['authentication_failure', 'brute_force', 'network', 'malware', 'web_attack', 'system', 'unknown'].includes(eventTypeRaw)
      ? eventTypeRaw
      : 'unknown';
  const sourceEventId = str(event.id) ?? str(event.event_id);
  return {
    eventId: sourceEventId ? `generic:${sourceEventId}` : `generic:${stableHash({ title, timestamp: timestamp.toISOString(), observables }).slice(0, 32)}`,
    source: 'generic',
    sourceEventId,
    eventType,
    severity,
    level: num(event.level),
    timestamp,
    rule: {
      id: str(event.rule_id) ?? 'generic',
      description: title,
      groups: ['generic'],
      mitre: { ids: [], tactics: [], techniques: [] },
    },
    asset: {
      hostname: str(event.hostname) ?? str(obj(event.asset)?.hostname),
      ip: str(event.ip) ?? str(obj(event.asset)?.ip),
    },
    observables: dedupeObservables(observables),
    evidence: { source: 'generic', payload: event },
    rawReference: sourceEventId,
    tags: ['generic', ...(options.isTest ? ['test'] : [])],
    isTest: Boolean(options.isTest),
  };
}

export function normalizeEvent(source: string, payload: unknown, options: NormalizeOptions = {}): NormalizedAlert {
  switch (source) {
    case 'wazuh':
      return normalizeWazuh(payload, options);
    case 'suricata':
      return normalizeSuricata(payload, options);
    case 'fail2ban':
      return normalizeFail2ban(payload, options);
    case 'generic':
      return normalizeGeneric(payload, options);
    default:
      throw errors.badRequest(`Unsupported alert source: ${source}`);
  }
}
