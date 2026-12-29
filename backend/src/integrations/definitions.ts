import { config } from '../config';
import { TheHiveClient } from './thehive';
import { CortexClient } from './cortex';
import { ShuffleClient, TracecatClient } from './orchestrators';
import { DfirClient } from './dfir';
import { OtxClient } from './otx';
import { TaxiiClient } from './taxii';
import { WazuhClient } from './wazuh';
import { DolphinClient } from './dolphin';
import { createExecutor, parseHostKeyAllowlist } from './executor';
import type { IntegrationState } from '../models/platform';

export interface FieldDefinition {
  key: string;
  label: string;
  type: 'text' | 'password' | 'number' | 'boolean' | 'select' | 'textarea';
  required?: boolean;
  secret?: boolean;
  options?: Array<{ value: string; label: string }>;
  placeholder?: string;
  help?: string;
}

export interface IntegrationContext {
  settings: Record<string, unknown>;
  secrets: Record<string, string>;
}

export interface HealthResult {
  state: IntegrationState;
  message: string;
  latencyMs: number;
  details?: Record<string, unknown>;
}

export interface IntegrationDefinition {
  key: string;
  name: string;
  category: string;
  description: string;
  capabilities: string[];
  fields: FieldDefinition[];
  envDefaults: () => { settings: Record<string, unknown>; secrets: Record<string, string> };
  isConfigured: (ctx: IntegrationContext) => boolean;
  missing: (ctx: IntegrationContext) => string[];
  test: (ctx: IntegrationContext) => Promise<HealthResult>;
}

function missingFields(ctx: IntegrationContext, required: string[], secretRequired: string[] = []): string[] {
  const missing: string[] = [];
  for (const key of required) {
    const value = ctx.settings[key];
    if (value === undefined || value === null || value === '' || (typeof value === 'number' && !Number.isFinite(value))) {
      missing.push(key);
    }
  }
  for (const key of secretRequired) {
    if (!ctx.secrets[key]) missing.push(key);
  }
  return missing;
}

async function timed(
  fn: () => Promise<{ ok: boolean; message: string; details?: Record<string, unknown> }>,
): Promise<HealthResult> {
  const started = Date.now();
  try {
    const result = await fn();
    return {
      state: result.ok ? 'connected' : 'configuration_incomplete',
      message: result.message,
      latencyMs: Date.now() - started,
      details: result.details,
    };
  } catch (err) {
    const error = err as { code?: string; status?: number; message?: string };
    const state: IntegrationState =
      error.code === 'authentication_failed' || error.status === 401 || error.status === 403
        ? 'authentication_failed'
        : error.code === 'timeout' || error.code === 'network_error'
          ? 'service_unavailable'
          : error.code === 'invalid_url'
            ? 'configuration_incomplete'
            : 'error';
    return {
      state,
      message: error.message ?? 'Connection test failed',
      latencyMs: Date.now() - started,
    };
  }
}

export const integrationDefinitions: Record<string, IntegrationDefinition> = {
  wazuh: {
    key: 'wazuh',
    name: 'Wazuh',
    category: 'Telemetry',
    description: 'Endpoint monitoring, inventory, vulnerability detection, SCA and active response.',
    capabilities: ['agents', 'inventory', 'vulnerabilities', 'sca', 'active-response', 'alerts-search', 'fim'],
    fields: [
      { key: 'url', label: 'Manager API URL', type: 'text', required: true, placeholder: 'https://wazuh.manager:55000' },
      { key: 'apiUser', label: 'API user', type: 'text', required: true },
      { key: 'apiPassword', label: 'API password', type: 'password', required: true, secret: true },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean', help: 'Must be enabled outside a lab.' },
      { key: 'indexerUrl', label: 'Indexer URL', type: 'text', placeholder: 'https://wazuh.indexer:9200', help: 'Used for alert search and threat hunting.' },
      { key: 'indexerUser', label: 'Indexer user', type: 'text' },
      { key: 'indexerPassword', label: 'Indexer password', type: 'password', secret: true },
      { key: 'ingestSecret', label: 'Webhook HMAC secret', type: 'password', secret: true, help: 'Shared secret Wazuh/Tracecat must use when posting alerts to /api/v1/ingest/wazuh.' },
      {
        key: 'vulnerabilityDetection',
        label: 'Vulnerability detection enabled',
        type: 'boolean',
        help: 'Enable only when Wazuh <vulnerability-detection> is enabled and the indexer is reachable; otherwise findings are reported as skipped, never fabricated.',
      },
    ],
    envDefaults: () => ({
      settings: {
        url: config.env.wazuh.url,
        apiUser: config.env.wazuh.user,
        verifyTls: config.env.wazuh.verifyTls,
        indexerUrl: config.env.wazuh.indexerUrl,
        indexerUser: config.env.wazuh.indexerUser,
        vulnerabilityDetection: config.env.wazuh.vulnerabilityDetection,
      },
      secrets: {
        apiPassword: config.env.wazuh.password,
        indexerPassword: config.env.wazuh.indexerPassword,
        ingestSecret: config.env.wazuh.ingestSecret,
      },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['url', 'apiUser'], ['apiPassword']).length === 0,
    missing: (ctx) => missingFields(ctx, ['url', 'apiUser'], ['apiPassword']),
    test: (ctx) => timed(() => new WazuhClient(ctx).testConnection()),
  },
  thehive: {
    key: 'thehive',
    name: 'TheHive',
    category: 'Case management',
    description: 'System of record for incident cases, observables and investigation tasks.',
    capabilities: ['cases', 'observables', 'tasks', 'case-updates'],
    fields: [
      { key: 'url', label: 'TheHive URL', type: 'text', required: true, placeholder: 'http://thehive:9000' },
      { key: 'apiKey', label: 'API key', type: 'password', required: true, secret: true },
      { key: 'apiStyle', label: 'API style', type: 'select', options: [{ value: 'v4', label: 'TheHive 4 (/api)' }, { value: 'v5', label: 'TheHive 5 (/api/v1)' }] },
      { key: 'organisation', label: 'Organisation', type: 'text', help: 'Required by some TheHive 5 deployments.' },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean' },
    ],
    envDefaults: () => ({
      settings: {
        url: config.env.thehive.url,
        apiStyle: config.env.thehive.apiStyle,
        organisation: config.env.thehive.organisation,
        verifyTls: true,
      },
      secrets: { apiKey: config.env.thehive.apiKey },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['url'], ['apiKey']).length === 0,
    missing: (ctx) => missingFields(ctx, ['url'], ['apiKey']),
    test: (ctx) => timed(() => new TheHiveClient(ctx).testConnection()),
  },
  cortex: {
    key: 'cortex',
    name: 'Cortex',
    category: 'Observable analysis',
    description: 'Runs configured analyzers against observables and authorized responders.',
    capabilities: ['analyzers', 'observable-analysis', 'responders'],
    fields: [
      { key: 'url', label: 'Cortex URL', type: 'text', required: true, placeholder: 'http://cortex:9001' },
      { key: 'apiKey', label: 'API key', type: 'password', required: true, secret: true },
      { key: 'defaultAnalyzer', label: 'Default analyzer ID or name', type: 'text' },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean' },
    ],
    envDefaults: () => ({
      settings: { url: config.env.cortex.url, defaultAnalyzer: config.env.cortex.defaultAnalyzer, verifyTls: true },
      secrets: { apiKey: config.env.cortex.apiKey },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['url'], ['apiKey']).length === 0,
    missing: (ctx) => missingFields(ctx, ['url'], ['apiKey']),
    test: (ctx) => timed(() => new CortexClient(ctx).testConnection()),
  },
  shuffle: {
    key: 'shuffle',
    name: 'Shuffle',
    category: 'SOAR',
    description:
      'Prevention workflow engine: receives qualifying alert events from the alert pipeline, runs the Babushka Prevention Triage workflow (webhook -> HTTP check -> decision desk handoff) and reports its status back.',
    capabilities: ['webhook-trigger', 'prevention-workflow', 'decision-handoff', 'workflow-status', 'response-coordination'],
    fields: [
      { key: 'url', label: 'Shuffle API URL', type: 'text', placeholder: 'http://shuffle-backend:5001' },
      { key: 'apiKey', label: 'API key', type: 'password', secret: true },
      { key: 'webhookUrl', label: 'Prevention workflow webhook URL', type: 'text', placeholder: 'http://shuffle-backend:5001/api/v1/hooks/webhook_...' },
      { key: 'webhookSecret', label: 'Webhook HMAC secret', type: 'password', secret: true },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean' },
    ],
    envDefaults: () => ({
      settings: { url: config.env.shuffle.url, webhookUrl: config.env.shuffle.webhookUrl, verifyTls: true },
      secrets: { apiKey: config.env.shuffle.apiKey, webhookSecret: config.env.shuffle.ingestSecret },
    }),
    isConfigured: (ctx) => Boolean(ctx.settings.webhookUrl || (ctx.settings.url && ctx.secrets.apiKey)),
    missing: (ctx) => (ctx.settings.webhookUrl || (ctx.settings.url && ctx.secrets.apiKey) ? [] : ['webhookUrl or (url + apiKey)']),
    test: (ctx) => timed(() => new ShuffleClient(ctx).testConnection()),
  },
  dfir: {
    key: 'dfir',
    name: 'Velociraptor DFIR / EDR',
    category: 'Endpoint & DFIR',
    description:
      'Velociraptor server behind the Babushka DFIR wrapper: endpoint sensor inventory, allow-listed live-response artifact collection and flow results.',
    capabilities: ['endpoint-inventory', 'live-response', 'artifact-collection', 'flow-results', 'edr-sensor'],
    fields: [
      { key: 'url', label: 'DFIR API URL', type: 'text', required: true, placeholder: 'http://dfir:9010' },
      { key: 'token', label: 'DFIR API token', type: 'password', required: true, secret: true },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean' },
    ],
    envDefaults: () => ({
      settings: { url: config.env.dfir.url, verifyTls: true },
      secrets: { token: config.env.dfir.token },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['url'], ['token']).length === 0,
    missing: (ctx) => missingFields(ctx, ['url'], ['token']),
    test: (ctx) => timed(() => new DfirClient(ctx).testConnection()),
  },
  tracecat: {
    key: 'tracecat',
    name: 'Tracecat',
    category: 'Orchestration',
    description: 'Proactive assessment/hunt orchestration and reactive webhook alert-triage workflows.',
    capabilities: ['health', 'reactive-alert-triage', 'workflow-webhook', 'service-callback'],
    fields: [
      { key: 'url', label: 'Tracecat API URL', type: 'text', required: true, placeholder: 'http://caddy:8510' },
      { key: 'healthPath', label: 'Health path', type: 'text', placeholder: '/api/health' },
      { key: 'serviceKey', label: 'Service key', type: 'password', secret: true },
      {
        key: 'alertWebhookUrl',
        label: 'Reactive alert webhook URL',
        type: 'text',
        placeholder: 'http://caddy:8510/api/webhooks/wf_.../...',
        help: 'Secret webhook URL of the committed alert-triage workflow. When set, qualifying alerts trigger Tracecat in addition to the Shuffle prevention workflow.',
      },
      { key: 'webhookUrl', label: 'Proactive workflow webhook URL', type: 'text' },
      { key: 'webhookSecret', label: 'Webhook secret value', type: 'password', secret: true },
      { key: 'webhookSecretHeader', label: 'Webhook secret header', type: 'text', placeholder: 'x-tracecat-webhook-secret' },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean' },
    ],
    envDefaults: () => ({
      settings: {
        url: config.env.tracecat.url,
        healthPath: config.env.tracecat.healthPath,
        alertWebhookUrl: config.env.tracecat.alertWebhookUrl,
        webhookUrl: config.env.tracecat.webhookUrl,
        webhookSecretHeader: config.env.tracecat.webhookSecretHeader,
        verifyTls: true,
      },
      secrets: { serviceKey: config.env.tracecat.serviceKey, webhookSecret: config.env.tracecat.webhookSecret },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['url']).length === 0,
    missing: (ctx) => missingFields(ctx, ['url']),
    test: (ctx) => timed(() => new TracecatClient(ctx).testConnection()),
  },
  otx: {
    key: 'otx',
    name: 'AlienVault OTX',
    category: 'Threat intelligence',
    description:
      'Public indicator context lookup without a key, plus subscribed pulse collection when an OTX API key is configured.',
    capabilities: ['public-indicator-lookup', 'pulse-sync', 'indicator-lookup', 'pagination', 'rate-limit-awareness'],
    fields: [
      { key: 'baseUrl', label: 'API base URL', type: 'text', placeholder: 'https://otx.alienvault.com/api/v1' },
      {
        key: 'apiKey',
        label: 'OTX API key (optional)',
        type: 'password',
        secret: true,
        help: 'Required for /pulses/subscribed pulse sync and /user/me. Leave empty for unauthenticated public indicator lookup (register at https://otx.alienvault.com).',
      },
      { key: 'pageSize', label: 'Pulses per page', type: 'number' },
    ],
    envDefaults: () => ({
      settings: { baseUrl: config.env.otx.baseUrl, pageSize: 50 },
      secrets: { apiKey: config.env.otx.apiKey },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['baseUrl']).length === 0,
    missing: (ctx) => missingFields(ctx, ['baseUrl']),
    test: (ctx) => timed(() => new OtxClient(ctx).testConnection()),
  },
  taxii: {
    key: 'taxii',
    name: 'TAXII / STIX',
    category: 'Threat intelligence',
    description: 'TAXII 2.x collection discovery, incremental object retrieval and STIX indicator normalization.',
    capabilities: ['discovery', 'collections', 'objects', 'stix-indicators', 'pagination'],
    fields: [
      { key: 'url', label: 'TAXII server URL', type: 'text', placeholder: 'https://taxii.example.org' },
      { key: 'apiRoot', label: 'API root (optional)', type: 'text' },
      { key: 'collectionId', label: 'Collection ID', type: 'text', required: true },
      { key: 'username', label: 'Username', type: 'text' },
      { key: 'password', label: 'Password', type: 'password', secret: true },
      { key: 'token', label: 'Bearer token', type: 'password', secret: true },
      { key: 'verifyTls', label: 'Verify TLS certificate', type: 'boolean' },
    ],
    envDefaults: () => ({
      settings: {
        url: config.env.taxii.url,
        apiRoot: config.env.taxii.apiRoot,
        collectionId: config.env.taxii.collectionId,
        username: config.env.taxii.username,
        verifyTls: config.env.taxii.verifyTls,
      },
      secrets: { password: config.env.taxii.password, token: config.env.taxii.token },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['collectionId']).length === 0 && Boolean(ctx.settings.url || ctx.settings.apiRoot),
    missing: (ctx) =>
      missingFields(ctx, ['collectionId']).concat(ctx.settings.url || ctx.settings.apiRoot ? [] : ['url or apiRoot']),
    test: (ctx) => timed(() => new TaxiiClient(ctx).testConnection()),
  },
  dolphin: {
    key: 'dolphin',
    name: 'Dolphin (local AI)',
    category: 'Local AI',
    description: 'Locally hosted model used for evidence interpretation and remediation preparation only.',
    capabilities: ['finding-analysis', 'investigation-planning', 'script-proposal', 'json-schema-output'],
    fields: [
      { key: 'provider', label: 'Runtime', type: 'select', options: [{ value: 'ollama', label: 'Ollama' }, { value: 'openai', label: 'OpenAI-compatible (LM Studio / llama.cpp)' }] },
      { key: 'baseUrl', label: 'Runtime base URL', type: 'text', required: true, placeholder: 'http://ollama:11434' },
      { key: 'model', label: 'Model tag', type: 'text', required: true, placeholder: 'dolphin3:latest' },
      { key: 'apiKey', label: 'API key (optional)', type: 'password', secret: true },
      { key: 'numCtx', label: 'Context length', type: 'number' },
      { key: 'temperature', label: 'Temperature', type: 'number' },
    ],
    envDefaults: () => ({
      settings: {
        provider: config.env.dolphin.provider,
        baseUrl: config.env.dolphin.baseUrl,
        model: config.env.dolphin.model,
        numCtx: config.env.dolphin.numCtx,
        temperature: config.env.dolphin.temperature,
      },
      secrets: { apiKey: config.env.dolphin.apiKey },
    }),
    isConfigured: (ctx) => missingFields(ctx, ['baseUrl', 'model']).length === 0,
    missing: (ctx) => missingFields(ctx, ['baseUrl', 'model']),
    test: (ctx) => timed(() => new DolphinClient(ctx).testConnection()),
  },
  executor: {
    key: 'executor',
    name: 'Execution adapter',
    category: 'Remediation',
    description: 'Restricted transport used for verified scans and approved remediation scripts. Never used by the AI directly.',
    capabilities: ['ssh', 'ansible', 'fixed-command', 'host-key-verification'],
    fields: [
      { key: 'adapter', label: 'Adapter', type: 'select', options: [{ value: 'disabled', label: 'Disabled' }, { value: 'ssh', label: 'SSH' }, { value: 'ansible', label: 'Ansible' }] },
      { key: 'sshUser', label: 'Remote user', type: 'text', placeholder: 'babushka' },
      { key: 'sshPort', label: 'SSH port', type: 'number' },
      { key: 'sshPrivateKeyPath', label: 'Private key path (server-side)', type: 'text', placeholder: '/run/secrets/babushka_ed25519' },
      { key: 'sshPassword', label: 'SSH password', type: 'password', secret: true },
      { key: 'sshHostKeySha256', label: 'Allowed host keys', type: 'textarea', help: 'Comma-separated host=SHA256:fingerprint entries. Required when verification is enabled.' },
      { key: 'useSudo', label: 'Use sudo -n', type: 'boolean' },
      { key: 'verifyHostKey', label: 'Verify host key', type: 'boolean' },
      { key: 'ansibleBin', label: 'ansible-playbook path', type: 'text' },
    ],
    envDefaults: () => ({
      settings: {
        adapter: config.env.executor.adapter,
        sshUser: config.env.executor.sshUser,
        sshPort: config.env.executor.sshPort,
        sshPrivateKeyPath: config.env.executor.sshPrivateKeyPath,
        sshHostKeySha256: config.env.executor.sshHostKeySha256,
        useSudo: true,
        verifyHostKey: config.remediation.requireHostKeyVerification,
        ansibleBin: config.env.executor.ansiblePlaybookBin,
      },
      secrets: { sshPassword: config.env.executor.sshPassword },
    }),
    isConfigured: (ctx) => {
      const adapter = String(ctx.settings.adapter ?? 'disabled');
      if (adapter === 'disabled') return false;
      if (!ctx.settings.sshUser) return false;
      if (adapter === 'ssh' && !ctx.settings.sshPrivateKeyPath && !ctx.secrets.sshPassword) return false;
      if (adapter === 'ssh' && ctx.settings.verifyHostKey !== false && parseHostKeyAllowlist(String(ctx.settings.sshHostKeySha256 ?? '')).size === 0) {
        return false;
      }
      return true;
    },
    missing: (ctx) => {
      const adapter = String(ctx.settings.adapter ?? 'disabled');
      const missing: string[] = [];
      if (adapter === 'disabled') missing.push('adapter');
      if (!ctx.settings.sshUser) missing.push('sshUser');
      if (adapter === 'ssh' && !ctx.settings.sshPrivateKeyPath && !ctx.secrets.sshPassword) missing.push('sshPrivateKeyPath or sshPassword');
      if (
        adapter === 'ssh' &&
        ctx.settings.verifyHostKey !== false &&
        parseHostKeyAllowlist(String(ctx.settings.sshHostKeySha256 ?? '')).size === 0
      ) {
        missing.push('sshHostKeySha256');
      }
      return missing;
    },
    test: async (ctx) => {
      const missing = integrationDefinitions.executor.missing(ctx);
      if (missing.length > 0) {
        return { state: 'configuration_incomplete', message: `Missing: ${missing.join(', ')}`, latencyMs: 0 };
      }
      const executor = createExecutor(ctx);
      return {
        state: 'configured',
        message: `${executor.name} adapter configured. Connectivity is verified against each allowlisted target at scan/execution time.`,
        latencyMs: 0,
      };
    },
  },
  lynis: {
    key: 'lynis',
    name: 'Lynis',
    category: 'Compliance scanner',
    description: 'Linux host auditing over the restricted execution adapter.',
    capabilities: ['linux-audit', 'hardening-index', 'warnings', 'suggestions'],
    fields: [
      { key: 'enabled', label: 'Enabled', type: 'boolean' },
      { key: 'binary', label: 'Lynis binary path', type: 'text', placeholder: '/usr/local/bin/lynis' },
    ],
    envDefaults: () => ({ settings: { enabled: config.env.scanners.lynisEnabled, binary: config.env.scanners.lynisBinary }, secrets: {} }),
    isConfigured: (ctx) => ctx.settings.enabled === true,
    missing: (ctx) => (ctx.settings.enabled === true ? [] : ['enabled']),
    test: async (ctx) => {
      if (ctx.settings.enabled !== true) {
        return { state: 'disabled', message: 'Lynis scanning is disabled', latencyMs: 0 };
      }
      return {
        state: 'configured',
        message: 'Lynis runs over the execution adapter against allowlisted assets. Per-host connectivity is verified during scans.',
        latencyMs: 0,
      };
    },
  },
  openscap: {
    key: 'openscap',
    name: 'OpenSCAP',
    category: 'Compliance scanner',
    description: 'XCCDF/SCAP baseline evaluation over the restricted execution adapter.',
    capabilities: ['xccdf', 'ssg-baselines', 'rule-results'],
    fields: [
      { key: 'enabled', label: 'Enabled', type: 'boolean' },
      { key: 'binary', label: 'oscap binary path', type: 'text', placeholder: '/usr/bin/oscap' },
      { key: 'datastream', label: 'SCAP datastream path', type: 'text', placeholder: '/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml' },
      { key: 'profile', label: 'XCCDF profile', type: 'text', placeholder: 'xccdf_org.ssgproject.content_profile_cis_level1_server' },
    ],
    envDefaults: () => ({
      settings: {
        enabled: config.env.scanners.openscapEnabled,
        binary: config.env.scanners.openscapBinary,
        datastream: config.env.scanners.openscapDatastream,
        profile: config.env.scanners.openscapProfile,
      },
      secrets: {},
    }),
    isConfigured: (ctx) => ctx.settings.enabled === true && Boolean(ctx.settings.datastream && ctx.settings.profile),
    missing: (ctx) =>
      ctx.settings.enabled === true
        ? ['datastream', 'profile'].filter((key) => !ctx.settings[key])
        : ['enabled'],
    test: async (ctx) => {
      if (ctx.settings.enabled !== true) {
        return { state: 'disabled', message: 'OpenSCAP scanning is disabled', latencyMs: 0 };
      }
      return {
        state: 'configured',
        message: 'OpenSCAP runs over the execution adapter against allowlisted assets. Per-host datastream availability is verified during scans.',
        latencyMs: 0,
      };
    },
  },
};

export function listDefinitionKeys(): string[] {
  return Object.keys(integrationDefinitions);
}
