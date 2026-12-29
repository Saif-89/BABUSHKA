import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';

export const PROPOSAL_STATUSES = [
  'draft',
  'validation_failed',
  'pending_approval',
  'approved',
  'rejected',
  'modification_requested',
  'deferred',
  'accepted_risk',
  'executing',
  'execution_failed',
  'verification_required',
  'verified_resolved',
  'reopened',
  'cancelled',
] as const;

const scriptSchema = new Schema(
  {
    language: { type: String, enum: ['bash', 'powershell', 'ansible', 'config'], required: true },
    content: { type: String, required: true, maxlength: 65536 },
    hash: { type: String, required: true },
    purpose: String,
    targetOs: String,
    requiredPrivileges: String,
    preconditions: { type: [String], default: [] },
    expectedChanges: { type: [String], default: [] },
    risks: { type: [String], default: [] },
    validationSteps: { type: [String], default: [] },
    rollbackSteps: { type: [String], default: [] },
    explanation: String,
  },
  { _id: false },
);

const proposalSchema = new Schema(
  {
    proposalId: { type: String, required: true, unique: true, index: true },
    findingId: { type: Schema.Types.ObjectId, ref: 'Finding', required: true, index: true },
    analysisId: { type: Schema.Types.ObjectId, ref: 'AiAnalysis', index: true },
    assetId: { type: String, required: true, index: true },
    assetHostname: String,
    targetHost: { type: String, required: true },
    title: { type: String, required: true, maxlength: 300 },
    summary: { type: String, maxlength: 4000 },
    script: { type: scriptSchema, required: true },
    riskLevel: { type: String, enum: ['low', 'medium', 'high', 'critical'], default: 'medium' },
    validation: {
      status: { type: String, enum: ['pending', 'passed', 'failed', 'unverifiable'], default: 'pending', index: true },
      passed: { type: Boolean, default: false },
      checkedAt: Date,
      checks: [
        {
          id: String,
          name: String,
          severity: { type: String, enum: ['info', 'warning', 'blocking'] },
          passed: Boolean,
          detail: String,
        },
      ],
      blockingIssues: { type: [String], default: [] },
      validatorVersion: String,
    },
    status: { type: String, enum: PROPOSAL_STATUSES, default: 'draft', index: true },
    decisions: [
      {
        decision: {
          type: String,
          enum: ['approve', 'reject', 'request_modification', 'defer', 'accept_risk'],
          required: true,
        },
        by: { type: Schema.Types.ObjectId, ref: 'User', required: true },
        byEmail: String,
        at: { type: Date, default: () => new Date() },
        comment: String,
        scriptHash: String,
      },
    ],
    approvedScriptHash: String,
    approvedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    approvedAt: Date,
    executionIds: [{ type: Schema.Types.ObjectId, ref: 'RemediationExecution' }],
    verification: {
      status: { type: String, enum: ['not_started', 'pending', 'verified', 'failed', 'inconclusive'], default: 'not_started' },
      method: String,
      checkedAt: Date,
      details: { type: Schema.Types.Mixed },
    },
    createdBy: { type: Schema.Types.ObjectId, ref: 'User' },
    isTest: { type: Boolean, default: false },
  },
  { timestamps: true },
);

proposalSchema.index({ status: 1, createdAt: -1 });
proposalSchema.index({ findingId: 1, status: 1 });

export const RemediationProposal = mongoose.model('RemediationProposal', proposalSchema);
export type RemediationProposalDoc = InferSchemaType<typeof proposalSchema> & { _id: Types.ObjectId };

const executionSchema = new Schema(
  {
    executionId: { type: String, required: true, unique: true, index: true },
    proposalId: { type: Schema.Types.ObjectId, ref: 'RemediationProposal', required: true, index: true },
    assetId: { type: String, required: true, index: true },
    targetHost: String,
    adapter: { type: String, required: true },
    status: {
      type: String,
      enum: ['queued', 'running', 'succeeded', 'failed', 'timed_out', 'blocked'],
      default: 'queued',
      index: true,
    },
    scriptHash: { type: String, required: true },
    requestedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    approvedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    startedAt: Date,
    finishedAt: Date,
    durationMs: Number,
    exitCode: Number,
    stdout: String,
    stderr: String,
    error: String,
    verification: {
      status: { type: String, enum: ['not_started', 'pending', 'verified', 'failed', 'inconclusive'], default: 'not_started' },
      checkedAt: Date,
      details: { type: Schema.Types.Mixed },
      findingResolved: Boolean,
    },
  },
  { timestamps: true },
);

executionSchema.index({ createdAt: -1 });

export const RemediationExecution = mongoose.model('RemediationExecution', executionSchema);
export type RemediationExecutionDoc = InferSchemaType<typeof executionSchema> & { _id: Types.ObjectId };
