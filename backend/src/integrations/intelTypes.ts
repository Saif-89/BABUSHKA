import type { ObservableType } from '../utils/network';

export interface NormalizedIndicator {
  type: ObservableType;
  value: string;
  source: string;
  sourceId?: string;
  confidence?: number;
  confidenceBasis?: 'source_reported' | 'source_default' | 'aggregate';
  firstSeen?: Date;
  lastSeen?: Date;
  expiresAt?: Date;
  reference?: string;
  tags?: string[];
  campaigns?: string[];
  malwareFamilies?: string[];
  raw?: unknown;
}

export interface IntelSyncResult {
  source: string;
  fetched: number;
  normalized: number;
  skipped: number;
  pages: number;
  cursor?: Record<string, unknown>;
  errors: string[];
  durationMs: number;
}

export const DEFAULT_SOURCE_CONFIDENCE = 50;

export function parseDateOrUndefined(value: unknown): Date | undefined {
  if (typeof value !== 'string' || value.length === 0) return undefined;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date : undefined;
}
