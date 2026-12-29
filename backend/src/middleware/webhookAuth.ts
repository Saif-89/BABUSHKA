import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { config } from '../config';
import { errors } from '../core/errors';
import { recordAudit } from '../services/auditService';
import { resolveIntegration } from '../integrations/service';
import { WebhookEvent } from '../models/alerts';

export type IngestSource = 'wazuh' | 'suricata' | 'fail2ban' | 'generic';

function signatureHeader(req: Request): string | undefined {
  for (const name of ['x-babushka-signature', 'x-wazuh-signature', 'x-shuffle-signature', 'x-hub-signature-256']) {
    const value = req.headers[name];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return undefined;
}

function timestampHeader(req: Request): string | undefined {
  const value = req.headers['x-babushka-timestamp'] ?? req.headers['x-wazuh-timestamp'];
  return typeof value === 'string' ? value.trim() : undefined;
}

function parseTimestamp(raw: string | undefined): number | null {
  if (!raw) return null;
  if (/^\d{10,13}$/.test(raw)) {
    const numeric = Number(raw);
    return raw.length === 10 ? numeric * 1000 : numeric;
  }
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

async function secretFor(source: IngestSource): Promise<string> {
  if (source === 'wazuh') {
    const resolved = await resolveIntegration('wazuh');
    return resolved.secrets.ingestSecret || config.env.wazuh.ingestSecret || config.ingest.genericSecret;
  }
  return config.ingest.genericSecret;
}

export function webhookAuth(sourceInput: IngestSource | ((req: Request) => IngestSource)) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const source = typeof sourceInput === 'function' ? sourceInput(req) : sourceInput;
      const raw = (req as Request & { rawBody?: Buffer }).rawBody;
      if (!raw || raw.length === 0) throw errors.badRequest('Webhook body is empty');
      const provided = signatureHeader(req);
      const timestampRaw = timestampHeader(req);
      const secret = await secretFor(source);

      if (!config.ingest.requireSignature) {
        (req as Request & { webhook?: { verified: boolean; source: IngestSource } }).webhook = { verified: false, source };
        next();
        return;
      }

      if (!secret) {
        throw errors.unavailable(
          'webhook',
          `No ingestion secret is configured for ${source}. Set WAZUH_INGEST_SECRET or BABUSHKA_INGEST_SECRET.`,
        );
      }
      if (!provided) throw errors.unauthorized('Missing webhook signature');
      const timestamp = parseTimestamp(timestampRaw);
      if (!timestamp) throw errors.unauthorized('Missing or invalid webhook timestamp');
      const skewMs = Math.abs(Date.now() - timestamp);
      if (skewMs > config.ingest.replayWindowSeconds * 1000) {
        throw errors.unauthorized('Webhook timestamp is outside the replay window');
      }

      const expectedHex = crypto
        .createHmac('sha256', secret)
        .update(`${timestampRaw}.`)
        .update(raw)
        .digest('hex');
      const candidates = provided
        .split(/[,\s]+/)
        .map((entry) => entry.trim().replace(/^sha256=/i, '').toLowerCase())
        .filter((entry) => /^[a-f0-9]{64}$/.test(entry));
      const matched = candidates.some((candidate) => {
        const a = Buffer.from(candidate, 'hex');
        const b = Buffer.from(expectedHex, 'hex');
        return a.length === b.length && crypto.timingSafeEqual(a, b);
      });
      if (!matched) {
        await recordAudit({
          action: 'webhook.signature_rejected',
          actor: { type: 'webhook', label: source },
          outcome: 'denied',
          ip: req.ip,
          requestId: req.requestId,
          details: { source },
        });
        throw errors.unauthorized('Invalid webhook signature');
      }

      const ledgerKey = `sig:${source}:${crypto.createHash('sha256').update(raw).digest('hex').slice(0, 32)}`;
      try {
        await WebhookEvent.create({
          key: ledgerKey,
          source,
          status: 'received',
          sourceIp: req.ip,
          signatureVerified: true,
          payloadHash: crypto.createHash('sha256').update(raw).digest('hex'),
          payloadBytes: raw.length,
        });
      } catch (err) {
        if ((err as { code?: number }).code === 11000) {
          throw errors.conflict('Duplicate webhook delivery detected');
        }
        throw err;
      }

      (req as Request & { webhook?: { verified: boolean; source: IngestSource } }).webhook = { verified: true, source };
      next();
    } catch (err) {
      next(err);
    }
  };
}
