import type { EventType, Severity } from '../models/alerts';
import type { NormalizedAlert } from './normalizer';

export interface ResponsePolicy {
  workflowKey: string;
  triggerSoar: boolean;
  requireApprovalForContainment: boolean;
  allowedActions: string[];
  rationale: string;
}

const SEVERITY_RANK: Record<Severity, number> = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Predefined reactive policy. Policies decide *whether* a workflow is started;
 * they never execute containment. Every containment action requires a human
 * approval and a separate execution step (see alertService).
 */
export function responsePolicyFor(alert: NormalizedAlert): ResponsePolicy {
  const rank = SEVERITY_RANK[alert.severity];
  const eventType: EventType = alert.eventType;

  if (eventType === 'brute_force' || eventType === 'authentication_failure') {
    return {
      workflowKey: 'auth-abuse-response',
      triggerSoar: rank >= 2,
      requireApprovalForContainment: true,
      allowedActions: ['wazuh_active_response:firewall-drop', 'wazuh_active_response:host-deny'],
      rationale: 'Repeated authentication failures warrant enrichment and analyst-approved source blocking.',
    };
  }
  if (eventType === 'network' || eventType === 'malware') {
    return {
      workflowKey: 'network-threat-response',
      triggerSoar: rank >= 2,
      requireApprovalForContainment: true,
      allowedActions: ['wazuh_active_response:firewall-drop'],
      rationale: 'Network or malware indicators require validation before any blocking action.',
    };
  }
  if (eventType === 'web_attack') {
    return {
      workflowKey: 'web-attack-response',
      triggerSoar: rank >= 2,
      requireApprovalForContainment: true,
      allowedActions: ['wazuh_active_response:host-deny'],
      rationale: 'Web attack patterns require evidence review and approval before blocking.',
    };
  }
  if (eventType === 'file_integrity' || eventType === 'user_management' || eventType === 'privilege_escalation') {
    return {
      workflowKey: 'endpoint-integrity-response',
      triggerSoar: rank >= 3,
      requireApprovalForContainment: true,
      allowedActions: ['wazuh_active_response:disable-account'],
      rationale: 'Endpoint integrity and privilege changes need human triage; account actions are never automatic.',
    };
  }
  if (eventType === 'vulnerability' || eventType === 'configuration' || eventType === 'monitoring') {
    return {
      workflowKey: 'posture-review',
      triggerSoar: false,
      requireApprovalForContainment: true,
      allowedActions: [],
      rationale: 'Posture events are handled by the proactive workflow, not by reactive containment.',
    };
  }
  if (eventType === 'authentication_success') {
    return {
      workflowKey: 'auth-success-review',
      triggerSoar: rank >= 3,
      requireApprovalForContainment: true,
      allowedActions: [],
      rationale: 'Successful authentication only escalates to the SOAR workflow at high severity.',
    };
  }
  return {
    workflowKey: 'generic-alert-triage',
    triggerSoar: rank >= 3,
    requireApprovalForContainment: true,
    allowedActions: [],
    rationale: 'Unclassified alerts are enriched and triaged; no containment action is authorized.',
  };
}

export function shouldTriggerShuffle(alert: NormalizedAlert): boolean {
  return responsePolicyFor(alert).triggerSoar;
}
