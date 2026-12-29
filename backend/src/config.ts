import path from 'node:path';
import fs from 'node:fs';
import dotenv from 'dotenv';
import { z } from 'zod';

// Load a .env sitting next to the repository root or the backend directory.
for (const candidate of [path.resolve(process.cwd(), '.env'), path.resolve(__dirname, '../../.env')]) {
  if (fs.existsSync(candidate)) {
    dotenv.config({ path: candidate, override: false });
  }
}

function str(name: string, fallback = ''): string {
  const value = process.env[name];
  return value === undefined || value === '' ? fallback : value;
}

function num(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function bool(name: string, fallback: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(raw.trim().toLowerCase());
}

function list(name: string): string[] {
  return str(name)
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
}

const nodeEnvSchema = z.enum(['development', 'test', 'production']);
const nodeEnv = nodeEnvSchema.catch('development').parse(str('NODE_ENV', 'development'));

const encryptionKeyRaw = str('APP_ENCRYPTION_KEY');
if (!encryptionKeyRaw) {
  throw new Error(
    'APP_ENCRYPTION_KEY is required. Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'base64\'))"',
  );
}
let encryptionKey: Buffer;
try {
  encryptionKey = Buffer.from(encryptionKeyRaw, 'base64');
} catch {
  throw new Error('APP_ENCRYPTION_KEY must be valid base64');
}
if (encryptionKey.length !== 32) {
  throw new Error('APP_ENCRYPTION_KEY must decode to exactly 32 bytes (AES-256)');
}

const publicOrigin = str('BABUSHKA_PUBLIC_ORIGIN', 'http://localhost:8610');
const cookieSecure = bool('BABUSHKA_COOKIE_SECURE', nodeEnv === 'production');
const remediationAllowlist = list('BABUSHKA_REMEDIATION_TARGET_ALLOWLIST');
if (
  nodeEnv === 'production' &&
  bool('BABUSHKA_REMEDIATION_ENABLED', false) &&
  remediationAllowlist.length === 0
) {
  throw new Error(
    'BABUSHKA_REMEDIATION_TARGET_ALLOWLIST must list at least one CIDR or host when remediation execution is enabled in production',
  );
}

export const config = {
  nodeEnv,
  isProduction: nodeEnv === 'production',
  isTest: nodeEnv === 'test',
  port: num('PORT', 8080),
  mongodbUri: str('MONGODB_URI', 'mongodb://babushka-mongo:27017/babushka'),
  mongodbDatabase: str('MONGODB_DATABASE', 'babushka'),
  logLevel: str('BABUSHKA_LOG_LEVEL', nodeEnv === 'production' ? 'info' : 'debug'),
  publicOrigin,
  trustProxy: str('BABUSHKA_TRUST_PROXY', '1'),
  cookie: {
    name: 'babushka_session',
    csrfName: 'babushka_csrf',
    secure: cookieSecure,
    sameSite: 'lax' as const,
    sessionTtlHours: num('BABUSHKA_SESSION_TTL_HOURS', 12),
  },
  encryptionKey,
  bootstrapAdmin: {
    email: str('BABUSHKA_BOOTSTRAP_ADMIN_EMAIL', 'admin@babushka.local').toLowerCase(),
    password: str('BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD'),
    name: str('BABUSHKA_BOOTSTRAP_ADMIN_NAME', 'Babushka Administrator'),
  },
  serviceToken: str('BABUSHKA_SERVICE_TOKEN'),
  allowedOrigins: list('BABUSHKA_ALLOWED_ORIGINS'),
  scheduler: {
    enabled: bool('BABUSHKA_SCHEDULER_ENABLED', true),
    assessmentCron: str('BABUSHKA_ASSESSMENT_CRON', '0 3 * * *'),
    huntingCron: str('BABUSHKA_HUNTING_CRON', '0 */6 * * *'),
    intelSyncCron: str('BABUSHKA_INTEL_SYNC_CRON', '*/30 * * * *'),
    healthCron: str('BABUSHKA_INTEGRATION_HEALTH_CRON', '*/5 * * * *'),
    timezone: str('BABUSHKA_SCHEDULER_TIMEZONE', 'UTC'),
  },
  retention: {
    auditDays: num('BABUSHKA_RETENTION_AUDIT_DAYS', 365),
    alertDays: num('BABUSHKA_RETENTION_ALERT_DAYS', 180),
    workflowDays: num('BABUSHKA_RETENTION_WORKFLOW_DAYS', 90),
  },
  ingest: {
    requireSignature: bool('BABUSHKA_INGEST_REQUIRE_SIGNATURE', true),
    genericSecret: str('BABUSHKA_INGEST_SECRET'),
    maxBodyBytes: str('BABUSHKA_INGEST_MAX_BYTES', '1mb'),
    replayWindowSeconds: num('BABUSHKA_INGEST_REPLAY_WINDOW_SECONDS', 300),
    testEventsAllowed: bool('BABUSHKA_ALLOW_TEST_EVENTS', nodeEnv !== 'production'),
  },
  ai: {
    autoAnalyze: bool('BABUSHKA_AI_AUTO_ANALYZE', false),
    maxPromptChars: num('BABUSHKA_AI_MAX_PROMPT_CHARS', 24000),
    timeoutMs: num('BABUSHKA_AI_TIMEOUT_MS', 180000),
    internalUrl: str('BABUSHKA_AI_INTERNAL_URL', 'http://babushka-api:8080'),
  },
  remediation: {
    enabled: bool('BABUSHKA_REMEDIATION_ENABLED', false),
    allowUnvalidatedScripts: bool('BABUSHKA_ALLOW_UNVALIDATED_SCRIPTS', false),
    requireHostKeyVerification: bool('BABUSHKA_REQUIRE_HOST_KEY_VERIFICATION', true),
    targetAllowlist: remediationAllowlist,
    executionTimeoutSeconds: num('BABUSHKA_REMEDIATION_TIMEOUT_SEC', 300),
    maxScriptBytes: num('BABUSHKA_REMEDIATION_MAX_SCRIPT_BYTES', 65536),
  },
  scanners: {
    targetAllowlist: list('BABUSHKA_SCANNER_TARGET_ALLOWLIST'),
    maxAssetsPerRun: num('BABUSHKA_SCANNER_MAX_ASSETS_PER_RUN', 50),
    commandTimeoutSeconds: num('BABUSHKA_SCANNER_COMMAND_TIMEOUT_SEC', 600),
  },
  auditHashChain: bool('BABUSHKA_AUDIT_HASH_CHAIN', true),
  env: {
    wazuh: {
      url: str('WAZUH_URL', 'https://wazuh.manager:55000'),
      user: str('WAZUH_API_USER', 'wazuh-wui'),
      password: str('WAZUH_API_PASSWORD'),
      verifyTls: bool('WAZUH_VERIFY_TLS', false),
      indexerUrl: str('WAZUH_INDEXER_URL', 'https://wazuh.indexer:9200'),
      indexerUser: str('WAZUH_INDEXER_USER', 'admin'),
      indexerPassword: str('WAZUH_INDEXER_PASSWORD'),
      ingestSecret: str('WAZUH_INGEST_SECRET'),
      vulnerabilityDetection: bool('WAZUH_VULNERABILITY_DETECTION', false),
    },
    thehive: {
      url: str('THEHIVE_URL'),
      apiKey: str('THEHIVE_API_KEY'),
      apiStyle: str('THEHIVE_API_STYLE', 'v4'),
      organisation: str('THEHIVE_ORGANISATION'),
    },
    cortex: {
      url: str('CORTEX_URL'),
      apiKey: str('CORTEX_API_KEY'),
      defaultAnalyzer: str('CORTEX_DEFAULT_ANALYZER'),
    },
    shuffle: {
      url: str('SHUFFLE_URL'),
      apiKey: str('SHUFFLE_API_KEY'),
      webhookUrl: str('SHUFFLE_WEBHOOK_URL'),
      ingestSecret: str('SHUFFLE_INGEST_SECRET'),
    },
    dfir: {
      url: str('DFIR_URL', 'http://dfir:9010'),
      token: str('DFIR_TOKEN'),
    },
    tracecat: {
      url: str('TRACECAT_URL', 'http://caddy:8510'),
      healthPath: str('TRACECAT_HEALTH_PATH', '/api/health'),
      serviceKey: str('TRACECAT_SERVICE_KEY'),
      alertWebhookUrl: str('TRACECAT_ALERT_WEBHOOK_URL'),
      webhookUrl: str('TRACECAT_WEBHOOK_URL'),
      webhookSecret: str('TRACECAT_WEBHOOK_SECRET'),
      webhookSecretHeader: str('TRACECAT_WEBHOOK_SECRET_HEADER', 'x-tracecat-webhook-secret'),
    },
    otx: {
      baseUrl: str('OTX_BASE_URL', 'https://otx.alienvault.com/api/v1'),
      apiKey: str('OTX_API_KEY'),
    },
    taxii: {
      url: str('TAXII_URL'),
      apiRoot: str('TAXII_API_ROOT'),
      collectionId: str('TAXII_COLLECTION_ID'),
      username: str('TAXII_USERNAME'),
      password: str('TAXII_PASSWORD'),
      token: str('TAXII_TOKEN'),
      verifyTls: bool('TAXII_VERIFY_TLS', true),
    },
    dolphin: {
      provider: str('DOLPHIN_PROVIDER', 'ollama') as 'ollama' | 'openai',
      baseUrl: str('DOLPHIN_BASE_URL', 'http://ollama:11434'),
      model: str('DOLPHIN_MODEL', 'dolphin3:latest'),
      apiKey: str('DOLPHIN_API_KEY'),
      numCtx: num('DOLPHIN_NUM_CTX', 8192),
      temperature: num('DOLPHIN_TEMPERATURE', 0.1),
    },
    executor: {
      adapter: str('EXECUTOR_ADAPTER', 'disabled') as 'ssh' | 'ansible' | 'disabled',
      sshUser: str('EXECUTOR_SSH_USER', 'babushka'),
      sshPort: num('EXECUTOR_SSH_PORT', 22),
      sshPrivateKeyPath: str('EXECUTOR_SSH_PRIVATE_KEY_PATH'),
      sshPassword: str('EXECUTOR_SSH_PASSWORD'),
      sshHostKeySha256: str('EXECUTOR_SSH_HOST_KEY_SHA256'),
      ansiblePlaybookBin: str('EXECUTOR_ANSIBLE_BIN', 'ansible-playbook'),
      ansibleInventory: str('EXECUTOR_ANSIBLE_INVENTORY'),
    },
    scanners: {
      lynisEnabled: bool('LYNIS_ENABLED', false),
      lynisBinary: str('LYNIS_BINARY', '/usr/local/bin/lynis'),
      openscapEnabled: bool('OPENSCAP_ENABLED', false),
      openscapBinary: str('OPENSCAP_BINARY', '/usr/bin/oscap'),
      openscapDatastream: str('OPENSCAP_DATASTREAM', '/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml'),
      openscapProfile: str('OPENSCAP_PROFILE', 'xccdf_org.ssgproject.content_profile_cis_level1_server'),
    },
  },
};

export type AppConfig = typeof config;

export function redactedConfigSummary() {
  return {
    nodeEnv: config.nodeEnv,
    mongodbDatabase: config.mongodbDatabase,
    scheduler: config.scheduler,
    ingest: { requireSignature: config.ingest.requireSignature, testEventsAllowed: config.ingest.testEventsAllowed },
    ai: { autoAnalyze: config.ai.autoAnalyze, maxPromptChars: config.ai.maxPromptChars },
    remediation: {
      enabled: config.remediation.enabled,
      allowUnvalidatedScripts: config.remediation.allowUnvalidatedScripts,
      requireHostKeyVerification: config.remediation.requireHostKeyVerification,
      targetAllowlist: config.remediation.targetAllowlist,
    },
  };
}
