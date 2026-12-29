import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';
import { SEVERITIES } from './alerts';

const campaignSchema = new Schema(
  {
    runId: { type: String, required: true, unique: true, index: true },
    name: { type: String, required: true, maxlength: 200 },
    description: { type: String, maxlength: 2000 },
    scenarios: { type: [String], default: [] },
    window: {
      from: Date,
      to: Date,
    },
    status: { type: String, enum: ['queued', 'running', 'completed', 'partial', 'failed'], default: 'queued', index: true },
    trigger: { type: String, enum: ['manual', 'scheduled', 'orchestration'], default: 'manual' },
    triggeredBy: { type: Schema.Types.ObjectId, ref: 'User' },
    startedAt: Date,
    finishedAt: Date,
    durationMs: Number,
    stats: {
      scenariosRun: { type: Number, default: 0 },
      scenariosFailed: { type: Number, default: 0 },
      observations: { type: Number, default: 0 },
      suspicious: { type: Number, default: 0 },
      potentialThreats: { type: Number, default: 0 },
      intelMatches: { type: Number, default: 0 },
      aiAnalyses: { type: Number, default: 0 },
    },
    errors: [{ scenario: String, message: String, at: { type: Date, default: () => new Date() } }],
    results: [{ type: Schema.Types.ObjectId, ref: 'HuntingResult' }],
  },
  { timestamps: true },
);

campaignSchema.index({ createdAt: -1 });

export const HuntingCampaign = mongoose.model('HuntingCampaign', campaignSchema);
export type HuntingCampaignDoc = InferSchemaType<typeof campaignSchema> & { _id: Types.ObjectId };

const huntingObservableSchema = new Schema(
  { type: { type: String, default: 'observable' }, value: { type: String, required: true }, field: String },
  { _id: false },
);

// Wrap in an explicit Schema: an inline array literal containing a `type`
// field is misread by Mongoose as an array type declaration (casts to [String]).
const huntingIntelMatchSchema = new Schema(
  {
    indicatorId: String,
    type: String,
    value: String,
    source: String,
    confidence: Number,
    expired: Boolean,
  },
  { _id: false },
);

const huntingResultSchema = new Schema(
  {
    campaignId: { type: Schema.Types.ObjectId, ref: 'HuntingCampaign', required: true, index: true },
    scenarioId: { type: String, required: true, index: true },
    scenarioName: String,
    title: { type: String, required: true, maxlength: 400 },
    description: { type: String, maxlength: 8000 },
    classification: {
      type: String,
      enum: ['observation', 'anomaly', 'suspicious_activity', 'potential_threat', 'confirmed_incident'],
      default: 'observation',
      index: true,
    },
    severity: { type: String, enum: SEVERITIES, default: 'low', index: true },
    confidence: { type: Number, min: 0, max: 1, default: 0.5 },
    assetIds: { type: [String], default: [] },
    hostnames: { type: [String], default: [] },
    observables: { type: [huntingObservableSchema], default: [] },
    evidence: [
      {
        source: String,
        description: String,
        data: { type: Schema.Types.Mixed },
        reference: String,
        timestamp: Date,
      },
    ],
    query: { type: Schema.Types.Mixed },
    intelMatches: { type: [huntingIntelMatchSchema], default: [] },
    falsePositiveNotes: String,
    recommendedFollowUp: { type: String, maxlength: 4000 },
    status: {
      type: String,
      enum: ['new', 'triaged', 'dismissed', 'escalated', 'confirmed'],
      default: 'new',
      index: true,
    },
    triage: {
      by: { type: Schema.Types.ObjectId, ref: 'User' },
      at: Date,
      comment: String,
    },
    incidentId: { type: Schema.Types.ObjectId, ref: 'Incident', index: true },
    aiAnalysisId: { type: Schema.Types.ObjectId, ref: 'AiAnalysis', index: true },
    isTest: { type: Boolean, default: false },
  },
  { timestamps: true },
);

huntingResultSchema.index({ createdAt: -1, classification: 1 });

export const HuntingResult = mongoose.model('HuntingResult', huntingResultSchema);
export type HuntingResultDoc = InferSchemaType<typeof huntingResultSchema> & { _id: Types.ObjectId };
