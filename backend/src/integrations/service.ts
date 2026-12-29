import type { Types } from 'mongoose';
import { Integration } from '../models/platform';
import { decryptSecret, encryptSecret } from '../core/crypto';
import { errors } from '../core/errors';
import { logger } from '../core/logger';
import { integrationDefinitions, type FieldDefinition, type HealthResult, type IntegrationContext, type IntegrationDefinition } from './definitions';

export interface ResolvedIntegration extends IntegrationContext {
  key: string;
  definition: IntegrationDefinition;
  enabled: boolean;
  configured: boolean;
  missing: string[];
  source: 'database' | 'environment' | 'defaults';
  status: {
    state: string;
    message?: string;
    lastCheckedAt?: Date;
    lastSuccessAt?: Date;
    lastErrorAt?: Date;
    lastError?: string;
    latencyMs?: number;
  };
  cursor: Record<string, unknown>;
  updatedAt?: Date;
}

const SECRET_CLEAR = '__CLEAR__';

function secretAad(key: string, field: string): string {
  return `integration:${key}:${field}`;
}

function definitionFor(key: string): IntegrationDefinition {
  const definition = integrationDefinitions[key];
  if (!definition) throw errors.notFound(`Unknown integration: ${key}`);
  return definition;
}

function decryptSecrets(key: string, stored: unknown): Record<string, string> {
  if (!stored || typeof stored !== 'object') return {};
  const output: Record<string, string> = {};
  for (const [field, value] of Object.entries(stored as Record<string, unknown>)) {
    if (typeof value !== 'string' || !value) continue;
    try {
      output[field] = decryptSecret(value, secretAad(key, field));
    } catch (err) {
      logger.error({ integration: key, field, err }, 'failed to decrypt integration secret');
      throw new Error(
        `Stored secret "${field}" for ${key} cannot be decrypted. APP_ENCRYPTION_KEY may have changed; re-enter the secret.`,
      );
    }
  }
  return output;
}

export async function ensureIntegrationDocuments(): Promise<void> {
  const existing = await Integration.find({}, { key: 1 }).lean();
  const existingKeys = new Set<string>(existing.map((doc) => String(doc.key)));
  for (const definition of Object.values(integrationDefinitions)) {
    if (existingKeys.has(definition.key)) continue;
    const env = definition.envDefaults();
    const envCtx: IntegrationContext = { settings: env.settings, secrets: env.secrets };
    await Integration.create({
      key: definition.key,
      name: definition.name,
      category: definition.category,
      description: definition.description,
      capabilities: definition.capabilities,
      enabled: definition.isConfigured(envCtx),
      settings: env.settings,
      secretFields: definition.fields.filter((field) => field.secret).map((field) => field.key),
      secrets: {},
      status: { state: definition.isConfigured(envCtx) ? 'unknown' : 'configuration_incomplete' },
      cursor: {},
    });
  }
}

export async function resolveIntegration(key: string): Promise<ResolvedIntegration> {
  const definition = definitionFor(key);
  const env = definition.envDefaults();
  const doc = await Integration.findOne({ key }).lean();
  const storedSecrets = decryptSecrets(key, doc?.secrets);
  const settings = { ...env.settings, ...((doc?.settings as Record<string, unknown> | undefined) ?? {}) };
  const secrets = { ...env.secrets, ...storedSecrets };
  const ctx: IntegrationContext = { settings, secrets };
  const configured = definition.isConfigured(ctx);
  const missing = definition.missing(ctx);
  const hasDatabaseConfig = Boolean(doc && (Object.keys((doc.settings as object) ?? {}).length > 0 || Object.keys(storedSecrets).length > 0));
  const hasEnvConfig = Object.values(env.secrets).some(Boolean) || env.settings.url !== undefined;
  const enabled = doc ? doc.enabled : configured;
  return {
    key,
    definition,
    settings,
    secrets,
    enabled,
    configured,
    missing,
    source: hasDatabaseConfig ? 'database' : hasEnvConfig ? 'environment' : 'defaults',
    status: (doc?.status as ResolvedIntegration['status']) ?? { state: enabled ? 'unknown' : 'configuration_incomplete' },
    cursor: (doc?.cursor as Record<string, unknown>) ?? {},
    updatedAt: doc?.updatedAt,
  };
}

export async function resolveAllIntegrations(): Promise<Record<string, ResolvedIntegration>> {
  const output: Record<string, ResolvedIntegration> = {};
  for (const key of Object.keys(integrationDefinitions)) {
    output[key] = await resolveIntegration(key);
  }
  return output;
}

export async function recordHealth(key: string, health: HealthResult): Promise<void> {
  const now = new Date();
  await Integration.updateOne(
    { key },
    {
      $set: {
        'status.state': health.state,
        'status.message': health.message,
        'status.lastCheckedAt': now,
        'status.latencyMs': health.latencyMs,
        ...(health.state === 'connected' || health.state === 'configured' ? { 'status.lastSuccessAt': now } : {}),
        ...(health.state === 'error' || health.state === 'service_unavailable' || health.state === 'authentication_failed'
          ? { 'status.lastErrorAt': now, 'status.lastError': health.message }
          : {}),
      },
    },
  );
}

export async function recordIntegrationError(key: string, message: string): Promise<void> {
  const now = new Date();
  await Integration.updateOne(
    { key },
    {
      $set: {
        'status.state': 'error',
        'status.message': message,
        'status.lastErrorAt': now,
        'status.lastError': message,
        'status.lastCheckedAt': now,
      },
    },
  ).catch((err) => logger.error({ key, err }, 'failed to record integration error'));
}

export async function testIntegration(key: string): Promise<HealthResult & { key: string }> {
  const resolved = await resolveIntegration(key);
  if (!resolved.enabled) {
    const health: HealthResult = {
      state: resolved.configured ? 'disabled' : 'configuration_incomplete',
      message: resolved.configured ? 'Integration is disabled' : `Missing configuration: ${resolved.missing.join(', ')}`,
      latencyMs: 0,
    };
    await recordHealth(key, health);
    return { key, ...health };
  }
  if (!resolved.configured) {
    const health: HealthResult = {
      state: 'configuration_incomplete',
      message: `Missing configuration: ${resolved.missing.join(', ')}`,
      latencyMs: 0,
    };
    await recordHealth(key, health);
    return { key, ...health };
  }
  const started = Date.now();
  let health: HealthResult;
  try {
    health = await resolved.definition.test(resolved);
  } catch (err) {
    health = {
      state: 'error',
      message: (err as Error).message,
      latencyMs: Date.now() - started,
    };
  }
  await recordHealth(key, health);
  return { key, ...health };
}

export async function testAllIntegrations(): Promise<Array<HealthResult & { key: string }>> {
  const results: Array<HealthResult & { key: string }> = [];
  for (const key of Object.keys(integrationDefinitions)) {
    results.push(await testIntegration(key));
  }
  return results;
}

function validateSettingValue(field: FieldDefinition, value: unknown): unknown {
  if (field.type === 'boolean') {
    if (typeof value !== 'boolean') throw errors.badRequest(`${field.label} must be a boolean`);
    return value;
  }
  if (field.type === 'number') {
    const parsed = typeof value === 'number' ? value : Number(value);
    if (!Number.isFinite(parsed)) throw errors.badRequest(`${field.label} must be a number`);
    return parsed;
  }
  if (field.type === 'select') {
    const allowed = (field.options ?? []).map((option) => option.value);
    if (typeof value !== 'string' || !allowed.includes(value)) {
      throw errors.badRequest(`${field.label} must be one of: ${allowed.join(', ')}`);
    }
    return value;
  }
  if (typeof value !== 'string') throw errors.badRequest(`${field.label} must be a string`);
  const trimmed = value.trim();
  if (trimmed.length > 8192) throw errors.badRequest(`${field.label} is too long`);
  if (/url$/i.test(field.key) || field.key === 'datastream' || field.key === 'sshPrivateKeyPath') {
    if (trimmed && /^https?:\/\//i.test(field.key === 'datastream' ? '' : trimmed)) {
      try {
        const url = new URL(trimmed);
        if (!['http:', 'https:'].includes(url.protocol)) throw new Error('protocol');
      } catch {
        throw errors.badRequest(`${field.label} must be a valid http(s) URL`);
      }
    }
  }
  return trimmed;
}

export interface SaveIntegrationInput {
  enabled?: boolean;
  settings?: Record<string, unknown>;
  secrets?: Record<string, string>;
}

export async function saveIntegration(key: string, input: SaveIntegrationInput, userId?: Types.ObjectId): Promise<void> {
  const definition = definitionFor(key);
  const fieldMap = new Map(definition.fields.map((field) => [field.key, field]));
  const doc = await Integration.findOne({ key });
  if (!doc) throw errors.notFound(`Integration ${key} not found`);

  const currentSecrets = decryptSecrets(key, doc.secrets);
  const nextSecrets: Record<string, string> = { ...currentSecrets };
  const nextSettings: Record<string, unknown> = { ...((doc.settings as Record<string, unknown>) ?? {}) };

  for (const [settingKey, value] of Object.entries(input.settings ?? {})) {
    const field = fieldMap.get(settingKey);
    if (!field) throw errors.badRequest(`Unknown setting "${settingKey}" for ${key}`);
    if (field.secret) throw errors.badRequest(`Secret "${settingKey}" must be submitted in the secrets object`);
    nextSettings[settingKey] = validateSettingValue(field, value);
  }

  const encryptedSecrets: Record<string, string> = {};
  for (const [secretKey, value] of Object.entries(input.secrets ?? {})) {
    const field = fieldMap.get(secretKey);
    if (!field || !field.secret) throw errors.badRequest(`Unknown secret field "${secretKey}" for ${key}`);
    if (typeof value !== 'string') throw errors.badRequest(`Secret "${secretKey}" must be a string`);
    if (value === SECRET_CLEAR) {
      delete nextSecrets[secretKey];
      continue;
    }
    if (value === '') continue; // keep the existing value
    if (value.length > 8192) throw errors.badRequest(`Secret "${secretKey}" is too long`);
    nextSecrets[secretKey] = value;
  }
  for (const [field, value] of Object.entries(nextSecrets)) {
    encryptedSecrets[field] = encryptSecret(value, secretAad(key, field));
  }

  const enabled = input.enabled ?? doc.enabled;
  const changed =
    input.enabled !== undefined ||
    Object.keys(input.settings ?? {}).length > 0 ||
    Object.keys(input.secrets ?? {}).some((entry) => (input.secrets?.[entry] ?? '') !== '');

  doc.settings = nextSettings;
  doc.secrets = encryptedSecrets;
  doc.enabled = enabled;
  if (changed) {
    doc.status = {
      ...(doc.status ?? {}),
      state: enabled ? 'unknown' : 'configuration_incomplete',
      message: enabled ? 'Configuration updated; run Test connection' : 'Integration disabled',
    } as typeof doc.status;
  }
  if (userId) doc.updatedBy = userId;
  await doc.save();
}

export interface PublicIntegration {
  key: string;
  name: string;
  category: string;
  description: string;
  capabilities: string[];
  enabled: boolean;
  configured: boolean;
  missing: string[];
  settings: Record<string, unknown>;
  secretSet: Record<string, boolean>;
  fields: FieldDefinition[];
  source: string;
  status: ResolvedIntegration['status'];
  updatedAt?: Date;
}

export async function publicIntegration(key: string): Promise<PublicIntegration> {
  const resolved = await resolveIntegration(key);
  const definition = resolved.definition;
  const secretFields = definition.fields.filter((field) => field.secret).map((field) => field.key);
  const settings = { ...resolved.settings };
  for (const field of secretFields) delete settings[field];
  const secretSet: Record<string, boolean> = {};
  for (const field of secretFields) secretSet[field] = Boolean(resolved.secrets[field]);
  return {
    key,
    name: definition.name,
    category: definition.category,
    description: definition.description,
    capabilities: definition.capabilities,
    enabled: resolved.enabled,
    configured: resolved.configured,
    missing: resolved.missing,
    settings,
    secretSet,
    fields: definition.fields,
    source: resolved.source,
    status: resolved.status,
    updatedAt: resolved.updatedAt,
  };
}

export async function publicIntegrations(): Promise<PublicIntegration[]> {
  return Promise.all(Object.keys(integrationDefinitions).map((key) => publicIntegration(key)));
}
