import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const EVENT_TYPES = [
  'authentication_failure',
  'authentication_success',
  'brute_force',
  'privilege_escalation',
  'user_management',
  'file_integrity',
  'malware',
  'network',
  'web_attack',
  'vulnerability',
  'configuration',
  'policy',
  'monitoring',
  'system',
  'unknown',
] as const;
export type EventType = (typeof EVENT_TYPES)[number];

const observableSchema = new Schema(
  {
    type: { type: String, required: true },
    value: { type: String, required: true },
    field: String,
  },
  { _id: false },
);

const enrichmentMatchSchema = new Schema(
  {
    indicatorId: String,
    type: String,
    value: String,
    source: String,
    confidence: Number,
    expired: Boolean,
    tags: [String],
  },
  { _id: false },
);

const externalCheckSchema = new Schema(
  {
    provider: String,
    indicator: String,
    status: String,
    summary: String,
    checkedAt: Date,
  },
  { _id: false },
);

const alertSchema = new Schema(
  {
    eventId: { type: String, required: true, unique: true, index: true },
    source: { type: String, required: true, index: true },
    sourceEventId: { type: String, index: true },
    eventType: { type: String, enum: EVENT_TYPES, default: 'unknown', index: true },
    severity: { type: String, enum: SEVERITIES, default: 'informational', index: true },
    level: { type: Number, index: true },
    timestamp: { type: Date, required: true, index: true },
    rule: {
      id: String,
      description: String,
      groups: [String],
      mitre: {
        ids: [String],
        tactics: [String],
        techniques: [String],
      },
    },
    asset: {
      assetId: { type: String, index: true },
      agentId: String,
      hostname: String,
      ip: String,
    },
    observables: { type: [observableSchema], default: [] },
    evidence: { type: Schema.Types.Mixed, default: {} },
    rawReference: String,
    raw: { type: Schema.Types.Mixed },
    status: {
      type: String,
      enum: ['received', 'queued', 'processing', 'processed', 'processed_with_errors', 'failed', 'duplicate'],
      default: 'received',
      index: true,
    },
    processing: {
      attempts: { type: Number, default: 0 },
      lockedAt: Date,
      lockedBy: String,
      lastError: String,
      completedAt: Date,
    },
    enrichment: {
      checkedAt: Date,
      matches: { type: [enrichmentMatchSchema], default: [] },
      externalChecks: { type: [externalCheckSchema], default: [] },
      errors: [String],
    },
    incidentId: { type: Schema.Types.ObjectId, ref: 'Incident', index: true },
    workflow: {
      provider: String,
      executionId: String,
      status: String,
      error: String,
      triggeredAt: Date,
      shuffleExecutionId: String,
      shuffleStatus: String,
      shuffleError: String,
    },
    ingestion: {
      receivedAt: { type: Date, default: () => new Date() },
      sourceIp: String,
      signatureVerified: Boolean,
      idempotencyKey: { type: String, index: true },
      userAgent: String,
    },
    isTest: { type: Boolean, default: false, index: true },
    tags: { type: [String], default: [] },
  },
  { timestamps: true },
);

alertSchema.index({ timestamp: -1, severity: 1 });
alertSchema.index({ 'rule.id': 1, timestamp: -1 });
alertSchema.index({ status: 1, createdAt: 1 });

export const Alert = mongoose.model('Alert', alertSchema);
export type AlertDoc = InferSchemaType<typeof alertSchema> & { _id: Types.ObjectId };

const responseActionSchema = new Schema(
  {
    actionId: { type: String, required: true },
    type: { type: String, required: true },
    target: String,
    parameters: { type: Schema.Types.Mixed, default: {} },
    requestedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    policy: String,
    status: {
      type: String,
      enum: ['pending_approval', 'approved', 'executing', 'executed', 'failed', 'rejected', 'cancelled'],
      default: 'pending_approval',
    },
    approval: {
      approvedBy: { type: Schema.Types.ObjectId, ref: 'User' },
      approvedAt: Date,
      comment: String,
    },
    requestedAt: { type: Date, default: () => new Date() },
    executedAt: Date,
    execution: {
      adapter: String,
      result: { type: Schema.Types.Mixed },
      error: String,
      durationMs: Number,
    },
    verification: {
      status: { type: String, enum: ['pending', 'verified', 'failed', 'inconclusive'], default: 'pending' },
      method: String,
      checkedAt: Date,
      details: { type: Schema.Types.Mixed },
    },
  },
  { _id: false },
);

const timelineEntrySchema = new Schema(
  {
    at: { type: Date, default: () => new Date() },
    actor: String,
    type: String,
    message: String,
    data: { type: Schema.Types.Mixed },
  },
  { _id: false },
);

const incidentSchema = new Schema(
  {
    dedupeKey: { type: String, required: true, unique: true, index: true },
    title: { type: String, required: true, maxlength: 300 },
    description: { type: String, maxlength: 20000 },
    severity: { type: String, enum: SEVERITIES, default: 'medium', index: true },
    status: {
      type: String,
      enum: ['open', 'investigating', 'contained', 'resolved', 'closed'],
      default: 'open',
      index: true,
    },
    source: { type: String, default: 'reactive' },
    alerts: [{ type: Schema.Types.ObjectId, ref: 'Alert' }],
    assets: [{ type: Schema.Types.ObjectId, ref: 'Asset' }],
    observables: { type: [observableSchema], default: [] },
    tags: { type: [String], default: [] },
    assignedTo: { type: Schema.Types.ObjectId, ref: 'User' },
    thehive: {
      caseId: String,
      caseNumber: Number,
      status: String,
      lastSyncAt: Date,
      lastError: String,
      url: String,
    },
    timeline: { type: [timelineEntrySchema], default: [] },
    responseActions: { type: [responseActionSchema], default: [] },
    huntingResultId: { type: Schema.Types.ObjectId, ref: 'HuntingResult' },
    decisionId: { type: Schema.Types.ObjectId, ref: 'Decision', index: true },
    isTest: { type: Boolean, default: false, index: true },
    closedAt: Date,
    closedBy: { type: Schema.Types.ObjectId, ref: 'User' },
  },
  { timestamps: true },
);

incidentSchema.index({ createdAt: -1, status: 1 });

export const Incident = mongoose.model('Incident', incidentSchema);
export type IncidentDoc = InferSchemaType<typeof incidentSchema> & { _id: Types.ObjectId };

const webhookEventSchema = new Schema(
  {
    key: { type: String, required: true, unique: true, index: true },
    source: { type: String, required: true, index: true },
    receivedAt: { type: Date, default: () => new Date() },
    status: { type: String, enum: ['received', 'accepted', 'duplicate', 'rejected', 'error'], default: 'received' },
    alertId: { type: Schema.Types.ObjectId, ref: 'Alert' },
    error: String,
    sourceIp: String,
    payloadHash: String,
    payloadBytes: Number,
    signatureVerified: Boolean,
  },
  { timestamps: true },
);

webhookEventSchema.index({ receivedAt: -1 });

export const WebhookEvent = mongoose.model('WebhookEvent', webhookEventSchema);
export type WebhookEventDoc = InferSchemaType<typeof webhookEventSchema> & { _id: Types.ObjectId };
