import { describe, expect, it } from 'vitest';
import mongoose from 'mongoose';
import { Alert } from '../models/alerts';
import { HuntingResult } from '../models/hunting';

// Regression coverage for array-of-subdocument schemas whose elements contain
// a field literally named `type` (Mongoose would otherwise cast to [String]).
describe('alert and hunting enrichment schemas', () => {
  it('stores indicator matches and external checks as typed subdocuments', () => {
    const doc = new Alert({
      eventId: 'wazuh:schema-test',
      source: 'wazuh',
      timestamp: new Date(),
      enrichment: {
        checkedAt: new Date(),
        matches: [
          {
            indicatorId: 'INTEL-1',
            type: 'ipv4',
            value: '203.0.113.10',
            source: 'taxii',
            confidence: 50,
            expired: false,
            tags: ['botnet-c2'],
          },
        ],
        externalChecks: [
          {
            provider: 'otx',
            indicator: 'ipv4:203.0.113.10',
            status: 'found',
            summary: 'context only',
            checkedAt: new Date(),
          },
        ],
        errors: [],
      },
    });
    expect(doc.validateSync()).toBeUndefined();
    expect(doc.enrichment?.matches?.[0]).toMatchObject({ type: 'ipv4', value: '203.0.113.10', source: 'taxii' });
    expect(doc.enrichment?.externalChecks?.[0]).toMatchObject({ provider: 'otx', status: 'found' });
  });

  it('keeps hunting intel matches typed as objects instead of strings', () => {
    const doc = new HuntingResult({
      campaignId: new mongoose.Types.ObjectId(),
      scenarioId: 'intel-hash-match',
      title: 'Hash match',
      intelMatches: [
        {
          indicatorId: 'INTEL-2',
          type: 'sha256',
          value: 'a'.repeat(64),
          source: 'taxii',
          confidence: 70,
          expired: false,
        },
      ],
    });
    expect(doc.validateSync()).toBeUndefined();
    expect(doc.intelMatches?.[0]).toMatchObject({ type: 'sha256', source: 'taxii' });
  });
});
