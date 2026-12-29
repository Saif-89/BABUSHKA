import { describe, expect, it } from 'vitest';
import {
  classifyWazuhEvent,
  normalizeEvent,
  normalizeFail2ban,
  normalizeSuricata,
  normalizeWazuh,
  parseWazuhTimestamp,
  severityFromLevel,
} from '../services/normalizer';

const wazuhPayload = {
  timestamp: '2026-02-11T09:15:12.345+0000',
  id: '1707650112.123456',
  agent: { id: '004', name: 'ws-042', ip: '172.30.46.21' },
  manager: { name: 'wazuh.manager' },
  rule: {
    level: 10,
    description: 'sshd: authentication failed',
    id: '5710',
    groups: ['authentication_failed', 'sshd'],
    mitre: { id: ['T1110'], tactic: ['Credential Access'], technique: ['Brute Force'] },
  },
  data: { srcip: '198.51.100.23', srcuser: 'root' },
  location: '/var/log/auth.log',
  full_log: 'Failed password for root from 198.51.100.23 port 51234 ssh2',
};

describe('Wazuh normalisation', () => {
  it('maps severity levels to the platform scale', () => {
    expect(severityFromLevel(15)).toBe('critical');
    expect(severityFromLevel(12)).toBe('high');
    expect(severityFromLevel(8)).toBe('medium');
    expect(severityFromLevel(5)).toBe('low');
    expect(severityFromLevel(4)).toBe('informational');
    expect(severityFromLevel(0)).toBe('informational');
  });

  it('classifies authentication failures', () => {
    expect(classifyWazuhEvent(['authentication_failed', 'sshd'], '5710', 'sshd: authentication failed')).toBe('brute_force');
    expect(classifyWazuhEvent(['authentication_failures'], '5710', 'sshd: authentication failed')).toBe('authentication_failure');
    expect(classifyWazuhEvent(['syscheck'], '550', 'Integrity checksum changed')).toBe('file_integrity');
    expect(classifyWazuhEvent(['web', 'attack'], '31103', 'SQL injection attempt')).toBe('web_attack');
  });

  it('produces stable identifiers and observables', () => {
    const normalized = normalizeWazuh(wazuhPayload);
    expect(normalized.eventId).toBe('wazuh:1707650112.123456');
    expect(normalized.source).toBe('wazuh');
    expect(normalized.severity).toBe('medium');
    expect(normalized.eventType).toBe('brute_force');
    expect(normalized.asset.assetId).toBe('wazuh:004');
    expect(normalized.asset.hostname).toBe('ws-042');
    expect(normalized.observables).toEqual(
      expect.arrayContaining([{ type: 'ipv4', value: '198.51.100.23', field: 'data.srcip' }]),
    );
    expect(normalized.rule.mitre.ids).toEqual(['T1110']);
    expect(normalized.isTest).toBe(false);
  });

  it('is deterministic when the source has no id', () => {
    const payload = { ...wazuhPayload, id: undefined };
    const first = normalizeWazuh(payload);
    const second = normalizeWazuh(payload);
    expect(first.eventId).toBe(second.eventId);
  });

  it('rejects an empty payload', () => {
    expect(() => normalizeWazuh({})).toThrow(/missing rule id/i);
  });

  it('parses Wazuh timestamps with a fallback', () => {
    expect(parseWazuhTimestamp('2026-02-11T09:15:12.345+0000', new Date(0)).toISOString()).toBe('2026-02-11T09:15:12.345Z');
    const fallback = new Date('2020-01-01T00:00:00Z');
    expect(parseWazuhTimestamp('not-a-date', fallback)).toBe(fallback);
  });
});

describe('Suricata and Fail2ban normalisation', () => {
  it('normalises a Suricata alert', () => {
    const normalized = normalizeSuricata({
      timestamp: '2026-02-11T09:16:00.000000+0000',
      flow_id: 12345,
      src_ip: '203.0.113.9',
      dest_ip: '172.30.46.21',
      dest_port: 22,
      proto: 'TCP',
      alert: { signature: 'ET SCAN Potential SSH Scan', signature_id: 2001219, severity: 2, category: 'Attempted Information Leak' },
    });
    expect(normalized.source).toBe('suricata');
    expect(normalized.eventType).toBe('network');
    expect(normalized.severity).toBe('medium');
    expect(normalized.observables.map((entry) => entry.value)).toContain('203.0.113.9');
  });

  it('normalises a Fail2ban ban', () => {
    const normalized = normalizeFail2ban({ jail: 'sshd', action: 'ban', ip: '198.51.100.7', failures: 6, timestamp: '2026-02-11T09:20:00Z' });
    expect(normalized.source).toBe('fail2ban');
    expect(normalized.eventType).toBe('authentication_failure');
    expect(normalized.observables[0]).toEqual({ type: 'ipv4', value: '198.51.100.7', field: 'ip' });
  });

  it('routes generic events through the generic normaliser', () => {
    const normalized = normalizeEvent('generic', { title: 'Test', severity: 'low', hostname: 'demo' });
    expect(normalized.source).toBe('generic');
    expect(normalized.severity).toBe('low');
    expect(normalized.asset.hostname).toBe('demo');
  });

  it('rejects unknown sources', () => {
    expect(() => normalizeEvent('unknown-source', {})).toThrow();
  });
});
