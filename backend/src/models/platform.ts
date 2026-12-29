import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';

export const INTEGRATION_KEYS = [
  'wazuh',
  'thehive',
  'cortex',
  'shuffle',
  'dfir',
  'tracecat',
  'otx',
  'taxii',
  'dolphin',
  'executor',
  'lynis',
  'openscap',
] as const;

export const INTEGRATION_STATES = [
  'connected',
  'configured',
  'disconnected',
  'authentication_failed',
  'configuration_incomplete',
  'sync_delayed',
  'service_unavailable',
  'error',
  'disabled',
  'unknown',
] as const;

export type IntegrationState = (typeof INTEGRATION_STATES)[number];

const integrationSchema = new Schema(
  {
    key: { type: String, enum: INTEGRATION_KEYS, required: true, unique: true, index: true },
    name: { type: String, required: true },
    category: String,
    description: String,
    enabled: { type: Boolean, default: false },
    settings: { type: Schema.Types.Mixed, default: {} },
    secretFields: { type: [String], default: [] },
    secrets: { type: Schema.Types.Mixed, default: {} },
    status: {
      state: { type: String, enum: INTEGRATION_STATES, default: 'unknown' },
      message: String,
      lastCheckedAt: Date,
      lastSuccessAt: Date,
      lastErrorAt: Date,
      lastError: String,
      latencyMs: Number,
    },
    capabilities: { type: [String], default: [] },
    cursor: { type: Schema.Types.Mixed, default: {} },
    updatedBy: { type: Schema.Types.ObjectId, ref: 'User' },
  },
  { timestamps: true },
);

integrationSchema.index({ 'status.state': 1 });

export const Integration = mongoose.model('Integration', integrationSchema);
export type IntegrationDoc = InferSchemaType<typeof integrationSchema> & { _id: Types.ObjectId };

const workflowExecutionSchema = new Schema(
  {
    executionId: { type: String, required: true, unique: true, index: true },
    provider: { type: String, enum: ['shuffle', 'tracecat', 'babushka'], required: true, index: true },
    workflowKey: { type: String, required: true, index: true },
    trigger: String,
    status: {
      type: String,
      enum: ['queued', 'running', 'succeeded', 'failed', 'skipped', 'pending_callback'],
      default: 'queued',
      index: true,
    },
    idempotencyKey: { type: String, unique: true, sparse: true },
    relatedType: String,
    relatedId: String,
    requestedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    input: { type: Schema.Types.Mixed },
    output: { type: Schema.Types.Mixed },
    providerExecutionId: String,
    error: String,
    startedAt: Date,
    finishedAt: Date,
    durationMs: Number,
  },
  { timestamps: true },
);

workflowExecutionSchema.index({ createdAt: -1 });

export const WorkflowExecution = mongoose.model('WorkflowExecution', workflowExecutionSchema);
export type WorkflowExecutionDoc = InferSchemaType<typeof workflowExecutionSchema> & { _id: Types.ObjectId };

const auditLogSchema = new Schema(
  {
    seq: { type: Number, required: true, unique: true, index: true },
    at: { type: Date, default: () => new Date(), index: true },
    actor: {
      type: { type: String, enum: ['user', 'service', 'system', 'webhook'], default: 'system' },
      userId: Schema.Types.ObjectId,
      email: String,
      role: String,
      label: String,
    },
    action: { type: String, required: true, index: true },
    resource: {
      type: { type: String },
      id: String,
      name: String,
    },
    outcome: { type: String, enum: ['success', 'failure', 'denied'], default: 'success', index: true },
    ip: String,
    userAgent: String,
    requestId: String,
    details: { type: Schema.Types.Mixed },
    prevHash: String,
    hash: String,
  },
  { timestamps: false },
);

auditLogSchema.index({ at: -1 });

export const AuditLog = mongoose.model('AuditLog', auditLogSchema);
export type AuditLogDoc = InferSchemaType<typeof auditLogSchema> & { _id: Types.ObjectId };

const settingSchema = new Schema(
  {
    key: { type: String, required: true, unique: true, index: true },
    value: { type: Schema.Types.Mixed },
    description: String,
    updatedBy: { type: Schema.Types.ObjectId, ref: 'User' },
  },
  { timestamps: true },
);

export const Setting = mongoose.model('Setting', settingSchema);
export type SettingDoc = InferSchemaType<typeof settingSchema> & { _id: Types.ObjectId };
