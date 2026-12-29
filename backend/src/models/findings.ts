import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';
import { SEVERITIES } from './alerts';

export const FINDING_CATEGORIES = [
  'os_update',
  'vulnerability',
  'configuration',
  'ssh',
  'auth_policy',
  'privileges',
  'services',
  'firewall',
  'ports',
  'logging',
  'monitoring',
  'fim',
  'docker',
  'baseline',
] as const;

export const FINDING_SOURCES = [
  'wazuh-vulnerability',
  'wazuh-sca',
  'wazuh-rootcheck',
  'lynis',
  'openscap',
  'osv',
  'manual',
] as const;

const findingSchema = new Schema(
  {
    fingerprint: { type: String, required: true, unique: true, index: true },
    assetId: { type: String, required: true, index: true },
    asset: { type: Schema.Types.ObjectId, ref: 'Asset', index: true },
    assetHostname: String,
    source: { type: String, enum: FINDING_SOURCES, required: true, index: true },
    category: { type: String, enum: FINDING_CATEGORIES, required: true, index: true },
    title: { type: String, required: true, maxlength: 400 },
    description: { type: String, required: true, maxlength: 8000 },
    severity: { type: String, enum: SEVERITIES, default: 'medium', index: true },
    evidence: [
      {
        source: String,
        description: String,
        observed: { type: Schema.Types.Mixed },
        expected: { type: Schema.Types.Mixed },
        reference: String,
        collectedAt: Date,
      },
    ],
    cve: { type: String, index: true },
    controlRef: { type: String, index: true },
    benchmark: String,
    expected: { type: String, maxlength: 4000 },
    observed: { type: String, maxlength: 8000 },
    remediation: { type: String, maxlength: 8000 },
    confidence: { type: Number, min: 0, max: 1, default: 0.8 },
    status: {
      type: String,
      enum: ['open', 'acknowledged', 'accepted_risk', 'remediation_pending', 'resolved', 'false_positive', 'reopened'],
      default: 'open',
      index: true,
    },
    statusReason: String,
    firstDetectedAt: { type: Date, required: true },
    lastDetectedAt: { type: Date, required: true, index: true },
    resolvedAt: Date,
    riskAcceptedBy: { type: Schema.Types.ObjectId, ref: 'User' },
    riskAcceptedUntil: Date,
    assessmentId: { type: Schema.Types.ObjectId, ref: 'Assessment', index: true },
    verification: {
      method: String,
      lastVerifiedAt: Date,
      result: { type: String, enum: ['pending', 'verified', 'failed', 'inconclusive'] },
      details: { type: Schema.Types.Mixed },
    },
    aiAnalysisId: { type: Schema.Types.ObjectId, ref: 'AiAnalysis' },
    tags: { type: [String], default: [] },
    isTest: { type: Boolean, default: false, index: true },
  },
  { timestamps: true },
);

findingSchema.index({ status: 1, severity: 1, lastDetectedAt: -1 });
findingSchema.index({ assetId: 1, source: 1, status: 1 });

export const Finding = mongoose.model('Finding', findingSchema);
export type FindingDoc = InferSchemaType<typeof findingSchema> & { _id: Types.ObjectId };

const assessmentSchema = new Schema(
  {
    runId: { type: String, required: true, unique: true, index: true },
    trigger: { type: String, enum: ['scheduled', 'manual', 'orchestration', 'verification'], default: 'manual', index: true },
    sources: { type: [String], default: [] },
    status: { type: String, enum: ['queued', 'running', 'completed', 'partial', 'failed'], default: 'queued', index: true },
    startedAt: Date,
    finishedAt: Date,
    durationMs: Number,
    triggeredBy: { type: Schema.Types.ObjectId, ref: 'User' },
    triggeredByService: String,
    scope: {
      assetIds: [String],
      allAssets: { type: Boolean, default: true },
    },
    assets: [
      {
        assetId: String,
        hostname: String,
        status: String,
        findingsCreated: Number,
        findingsUpdated: Number,
        findingsResolved: Number,
        error: String,
        sources: [
          {
            source: String,
            status: String,
            findings: Number,
            error: String,
            durationMs: Number,
          },
        ],
      },
    ],
    stats: {
      assetsScanned: { type: Number, default: 0 },
      assetsFailed: { type: Number, default: 0 },
      findingsCreated: { type: Number, default: 0 },
      findingsUpdated: { type: Number, default: 0 },
      findingsResolved: { type: Number, default: 0 },
      findingsBySeverity: {
        critical: { type: Number, default: 0 },
        high: { type: Number, default: 0 },
        medium: { type: Number, default: 0 },
        low: { type: Number, default: 0 },
        informational: { type: Number, default: 0 },
      },
      osv: { type: [Schema.Types.Mixed], default: [] },
    },
    errors: [{ source: String, message: String, at: { type: Date, default: () => new Date() } }],
  },
  { timestamps: true },
);

assessmentSchema.index({ createdAt: -1 });
assessmentSchema.index({ status: 1, createdAt: -1 });

export const Assessment = mongoose.model('Assessment', assessmentSchema);
export type AssessmentDoc = InferSchemaType<typeof assessmentSchema> & { _id: Types.ObjectId };
