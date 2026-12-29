import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';

const aiAnalysisSchema = new Schema(
  {
    scope: {
      type: String,
      enum: ['finding', 'hunting_result', 'incident', 'remediation_review'],
      required: true,
      index: true,
    },
    refId: { type: String, required: true, index: true },
    task: { type: String, required: true },
    status: {
      type: String,
      enum: ['queued', 'running', 'completed', 'failed', 'invalid_output'],
      default: 'queued',
      index: true,
    },
    provider: String,
    model: String,
    promptVersion: String,
    input: { type: Schema.Types.Mixed },
    inputHash: String,
    output: { type: Schema.Types.Mixed },
    rawResponse: String,
    validationErrors: [String],
    error: String,
    attempts: { type: Number, default: 0 },
    durationMs: Number,
    tokenUsage: {
      prompt: Number,
      completion: Number,
      total: Number,
    },
    safety: {
      injectionSignals: { type: [String], default: [] },
      redactions: { type: [String], default: [] },
      truncated: Boolean,
      promptChars: Number,
    },
    createdBy: { type: Schema.Types.ObjectId, ref: 'User' },
    completedAt: Date,
  },
  { timestamps: true },
);

aiAnalysisSchema.index({ scope: 1, refId: 1, createdAt: -1 });

export const AiAnalysis = mongoose.model('AiAnalysis', aiAnalysisSchema);
export type AiAnalysisDoc = InferSchemaType<typeof aiAnalysisSchema> & { _id: Types.ObjectId };
