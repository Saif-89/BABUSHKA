import mongoose, { Schema, type InferSchemaType, type Types } from 'mongoose';

export const ASSET_SOURCES = ['wazuh', 'manual', 'import'] as const;
export const AGENT_STATUS = ['active', 'disconnected', 'never_connected', 'pending', 'unknown'] as const;

const assetSchema = new Schema(
  {
    assetId: { type: String, required: true, unique: true, index: true },
    source: { type: String, enum: ASSET_SOURCES, default: 'wazuh', index: true },
    hostname: { type: String, required: true, index: true },
    displayName: { type: String },
    ip: { type: String, index: true },
    agent: {
      id: { type: String, index: true },
      name: { type: String },
      version: { type: String },
      status: { type: String, enum: AGENT_STATUS, default: 'unknown' },
      lastKeepAlive: { type: Date },
      registeredAt: { type: Date },
      group: { type: [String], default: [] },
    },
    os: {
      name: String,
      version: String,
      platform: String,
      arch: String,
      kernel: String,
      build: String,
    },
    criticality: { type: String, enum: ['low', 'medium', 'high', 'critical'], default: 'medium', index: true },
    environment: { type: String, enum: ['production', 'staging', 'development', 'lab', 'unknown'], default: 'unknown' },
    tags: { type: [String], default: [] },
    scanEnabled: { type: Boolean, default: true },
    inventory: {
      lastSyncedAt: Date,
      packageCount: Number,
      portCount: Number,
      packages: [
        {
          name: String,
          version: String,
          vendor: String,
          architecture: String,
        },
      ],
      ports: [
        {
          protocol: String,
          localIp: String,
          localPort: Number,
          state: String,
          process: String,
        },
      ],
    },
    vulnSummary: {
      critical: { type: Number, default: 0 },
      high: { type: Number, default: 0 },
      medium: { type: Number, default: 0 },
      low: { type: Number, default: 0 },
      total: { type: Number, default: 0 },
      lastScanAt: Date,
    },
    scaSummary: {
      score: Number,
      policies: [
        {
          policyId: String,
          name: String,
          score: Number,
          pass: Number,
          fail: Number,
          total: Number,
          lastScanAt: Date,
        },
      ],
      lastScanAt: Date,
    },
    monitoring: {
      agentHealthy: { type: Boolean, default: false },
      fimEnabled: { type: Boolean, default: false },
      scaEnabled: { type: Boolean, default: false },
      lastSeenAt: Date,
      coverage: { type: String, enum: ['full', 'partial', 'none'], default: 'none' },
    },
    notes: { type: String, maxlength: 4000 },
    metadata: { type: Schema.Types.Mixed, default: {} },
  },
  { timestamps: true },
);

assetSchema.index({ 'agent.status': 1 });
assetSchema.index({ hostname: 'text', ip: 'text', assetId: 'text' });

export const Asset = mongoose.model('Asset', assetSchema);
export type AssetDoc = InferSchemaType<typeof assetSchema> & { _id: Types.ObjectId };
