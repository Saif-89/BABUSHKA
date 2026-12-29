import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';

export const INTEL_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5', 'email', 'cve'] as const;

const sourceEntrySchema = new Schema(
  {
    source: { type: String, required: true },
    sourceId: String,
    confidence: { type: Number, min: 0, max: 100 },
    confidenceBasis: { type: String, enum: ['source_reported', 'source_default', 'aggregate'] },
    firstSeen: Date,
    lastSeen: Date,
    expiresAt: Date,
    reference: String,
    feed: String,
    tags: { type: [String], default: [] },
    collectedAt: { type: Date, default: () => new Date() },
  },
  { _id: false },
);

const indicatorSchema = new Schema(
  {
    indicatorId: { type: String, required: true, unique: true, index: true },
    type: { type: String, enum: INTEL_TYPES, required: true, index: true },
    value: { type: String, required: true, index: true },
    sources: { type: [sourceEntrySchema], default: [] },
    confidence: { type: Number, min: 0, max: 100, default: 0, index: true },
    tags: { type: [String], default: [] },
    campaigns: { type: [String], default: [] },
    malwareFamilies: { type: [String], default: [] },
    firstSeen: Date,
    lastSeen: Date,
    expiresAt: { type: Date, index: true },
    active: { type: Boolean, default: true, index: true },
    rawReference: String,
    matchCount: { type: Number, default: 0 },
    lastMatchedAt: Date,
  },
  { timestamps: true },
);

indicatorSchema.index({ type: 1, value: 1 }, { unique: true });
indicatorSchema.index({ active: 1, confidence: -1 });
indicatorSchema.index({ tags: 1 });

export const ThreatIndicator = mongoose.model('ThreatIndicator', indicatorSchema);
export type ThreatIndicatorDoc = InferSchemaType<typeof indicatorSchema> & { _id: Types.ObjectId };
