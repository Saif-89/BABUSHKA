import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';
import { SEVERITIES } from './alerts';

export const DECISION_STATUSES = [
  'pending',
  'investigating',
  'block_requested',
  'block_approved',
  'block_executing',
  'block_executed',
  'blocked',
  'block_failed',
  'report_ready',
  'closed',
  'dismissed',
] as const;

export const DECISION_ACTIONS = ['block_ip', 'investigate', 'write_report', 'dismiss'] as const;

const checkSchema = new Schema(
  {
    key: { type: String, required: true },
    label: { type: String, required: true },
    passed: { type: Boolean, required: true },
    detail: String,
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

const stepSchema = new Schema(
  {
    at: { type: Date, default: () => new Date() },
    step: { type: String, required: true },
    status: { type: String, enum: ['ok', 'failed', 'skipped', 'running'], default: 'ok' },
    detail: String,
  },
  { _id: false },
);

const observableSchema = new Schema(
  {
    type: { type: String, required: true },
    value: { type: String, required: true },
    field: String,
  },
  { _id: false },
);

const decisionSchema = new Schema(
  {
    decisionId: { type: String, required: true, unique: true, index: true },
    title: { type: String, required: true, maxlength: 320 },
    summary: { type: String, maxlength: 4000 },
    severity: { type: String, enum: SEVERITIES, default: 'medium', index: true },
    status: { type: String, enum: DECISION_STATUSES, default: 'pending', index: true },
    source: { type: String, default: 'shuffle' },
    alertId: { type: Schema.Types.ObjectId, ref: 'Alert', index: true },
    incidentId: { type: Schema.Types.ObjectId, ref: 'Incident', index: true },
    eventId: { type: String, index: true },
    eventType: String,
    rule: {
      id: String,
      description: String,
    },
    srcIp: { type: String, index: true },
    targetIp: String,
    targetAgentId: String,
    targetHostname: String,
    observables: { type: [observableSchema], default: [] },
    isTest: { type: Boolean, default: false, index: true },
    checks: { type: [checkSchema], default: [] },
    recommendedActions: { type: [String], default: [] },
    workflowExecutionId: { type: String, index: true },
    workflowProvider: String,
    workflowStatus: String,
    chosenAction: { type: String, enum: [...DECISION_ACTIONS, null], default: null },
    decidedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    decidedAt: Date,
    responseActionId: { type: String, index: true },
    investigation: {
      status: { type: String, enum: ['idle', 'running', 'completed', 'failed'], default: 'idle' },
      startedAt: Date,
      completedAt: Date,
      error: String,
      intel: { type: Schema.Types.Mixed },
      thehive: { type: Schema.Types.Mixed },
      cortex: { type: Schema.Types.Mixed },
      dfir: { type: Schema.Types.Mixed },
      steps: { type: [stepSchema], default: [] },
    },
    report: {
      title: String,
      markdown: String,
      generatedAt: Date,
      generatedBy: String,
      version: { type: Number, default: 0 },
    },
    dismissed: {
      reason: String,
      at: Date,
      by: String,
    },
    timeline: { type: [timelineEntrySchema], default: [] },
  },
  { timestamps: true },
);

decisionSchema.index({ createdAt: -1, status: 1 });
decisionSchema.index({ isTest: 1, createdAt: -1 });

export const Decision = mongoose.model('Decision', decisionSchema);
export type DecisionDoc = InferSchemaType<typeof decisionSchema> & { _id: Types.ObjectId };
