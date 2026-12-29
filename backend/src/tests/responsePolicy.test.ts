import { describe, expect, it } from 'vitest';
import { normalizeSuricata, normalizeWazuh, type NormalizedAlert } from '../services/normalizer';
import { responsePolicyFor, shouldTriggerShuffle } from '../services/responsePolicy';

const bruteForce = normalizeWazuh({
  timestamp: '2026-02-11T09:15:12.345+0000',
  id: 'test-1',
  agent: { id: '004', name: 'ws-042', ip: '172.30.46.21' },
  rule: { level: 12, description: 'sshd brute force', id: '5712', groups: ['authentication_failed', 'sshd', 'authentication_failures'] },
  data: { srcip: '198.51.100.23' },
  full_log: 'Failed password for root from 198.51.100.23',
});

function policyFor(overrides: Partial<NormalizedAlert>): NormalizedAlert {
  return { ...bruteForce, ...overrides };
}

describe('response policy', () => {
  it('requires human approval for every containment path', () => {
    for (const eventType of ['brute_force', 'network', 'malware', 'web_attack', 'file_integrity', 'user_management'] as const) {
      const policy = responsePolicyFor(policyFor({ eventType, severity: 'critical' }));
      expect(policy.requireApprovalForContainment).toBe(true);
    }
  });

  it('selects the auth abuse workflow for brute force', () => {
    const policy = responsePolicyFor(bruteForce);
    expect(policy.workflowKey).toBe('auth-abuse-response');
    expect(policy.triggerSoar).toBe(true);
    expect(policy.allowedActions).toContain('wazuh_active_response:firewall-drop');
  });

  it('does not trigger SOAR for low severity authentication failures', () => {
    const policy = responsePolicyFor(policyFor({ eventType: 'authentication_failure', severity: 'low' }));
    expect(policy.triggerSoar).toBe(false);
    expect(policy.workflowKey).toBe('auth-abuse-response');
  });

  it('never authorizes containment for posture events', () => {
    const policy = responsePolicyFor(policyFor({ eventType: 'configuration', severity: 'critical' }));
    expect(policy.triggerSoar).toBe(false);
    expect(policy.allowedActions).toEqual([]);
  });

  it('routes network attacks to the network workflow', () => {
    const suricata = normalizeSuricata({
      timestamp: '2026-02-11T09:16:00Z',
      flow_id: 1,
      src_ip: '203.0.113.9',
      dest_ip: '172.30.46.21',
      alert: { signature: 'ET SCAN Potential SSH Scan', signature_id: 1, severity: 1 },
    });
    const policy = responsePolicyFor(suricata);
    expect(policy.workflowKey).toBe('network-threat-response');
    expect(policy.triggerSoar).toBe(true);
    expect(shouldTriggerShuffle(suricata)).toBe(true);
  });
});
