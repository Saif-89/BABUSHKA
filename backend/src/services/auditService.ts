import crypto from 'node:crypto';
import type { Request } from 'express';
import { AuditLog, Setting } from '../models/platform';
import type { Role } from '../models/identity';
import { config } from '../config';
import { redactDeep } from '../utils/redact';
import { logger } from '../core/logger';

export interface AuditActor {
  type: 'user' | 'service' | 'system' | 'webhook';
  userId?: string;
  email?: string;
  role?: Role;
  label?: string;
}

export interface AuditInput {
  action: string;
  actor: AuditActor;
  resource?: { type?: string; id?: string; name?: string };
  outcome?: 'success' | 'failure' | 'denied';
  ip?: string;
  userAgent?: string;
  requestId?: string;
  details?: unknown;
}

const CHAIN_KEY = 'audit.chain';
let writeQueue: Promise<unknown> = Promise.resolve();

function canonical(payload: Record<string, unknown>): string {
  const sort = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(sort);
    // Normalize BSON/ObjectId instances so a value hashed before Mongoose casting
    // (e.g. a hex string) equals the value read back from MongoDB (an ObjectId).
    if (value && typeof value === 'object' && typeof (value as { toHexString?: () => string }).toHexString === 'function') {
      return (value as { toHexString: () => string }).toHexString();
    }
    if (value instanceof Date) return value.toISOString();
    if (value && typeof value === 'object') {
      return Object.keys(value as Record<string, unknown>)
        .sort()
        .reduce<Record<string, unknown>>((acc, key) => {
          acc[key] = sort((value as Record<string, unknown>)[key]);
          return acc;
        }, {});
    }
    return value;
  };
  return JSON.stringify(sort(payload));
}

function computeHash(entry: Record<string, unknown>, prevHash: string): string {
  return crypto.createHash('sha256').update(`${prevHash}|${canonical(entry)}`).digest('hex');
}

/**
 * Append an audit entry. Writes are serialized in-process so the hash chain is
 * gapless; running several API replicas would require a durable queue instead.
 */
export function recordAudit(input: AuditInput): Promise<void> {
  const task = writeQueue.then(async () => {
    try {
      const chain = await Setting.findOne({ key: CHAIN_KEY }).lean();
      const prevSeq = Number((chain?.value as { seq?: number } | undefined)?.seq ?? 0);
      const prevHash = String((chain?.value as { hash?: string } | undefined)?.hash ?? '');
      const seq = prevSeq + 1;
      const at = new Date();
      // `details` must always be an object so the hash computed here matches the
      // hash recomputed by verifyAuditChain (which defaults a missing field to {}).
      const details = redactDeep(input.details ?? {}) ?? {};
      const resource = input.resource ?? {};
      const entry = {
        seq,
        at: at.toISOString(),
        actor: input.actor,
        action: input.action,
        resource,
        outcome: input.outcome ?? 'success',
        ip: input.ip,
        userAgent: input.userAgent,
        requestId: input.requestId,
        details,
      };
      const hash = config.auditHashChain ? computeHash(entry, prevHash) : '';
      await AuditLog.create({
        seq,
        at,
        actor: input.actor,
        action: input.action,
        resource,
        outcome: input.outcome,
        ip: input.ip,
        userAgent: input.userAgent,
        requestId: input.requestId,
        details,
        prevHash,
        hash,
      });
      await Setting.updateOne(
        { key: CHAIN_KEY },
        { $set: { value: { seq, hash: hash || prevHash }, description: 'Tamper-evident audit hash chain head' } },
        { upsert: true },
      );
    } catch (err) {
      logger.error({ err, action: input.action }, 'failed to write audit log');
    }
  });
  writeQueue = task.catch(() => undefined);
  return task;
}

export function auditActorFromRequest(req: Request, fallback?: AuditActor): AuditActor {
  if (req.user) {
    return { type: 'user', userId: req.user.id, email: req.user.email, role: req.user.role };
  }
  if (req.service) return { type: 'service', label: req.service };
  return fallback ?? { type: 'system', label: 'system' };
}

export async function auditFromRequest(
  req: Request,
  input: Omit<AuditInput, 'actor' | 'ip' | 'userAgent' | 'requestId'> & { actor?: AuditActor },
): Promise<void> {
  await recordAudit({
    ...input,
    actor: input.actor ?? auditActorFromRequest(req),
    ip: req.ip,
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'].slice(0, 400) : undefined,
    requestId: req.requestId,
  });
}

export async function verifyAuditChain(): Promise<{
  valid: boolean;
  checked: number;
  brokenAt?: number;
  reason?: string;
}> {
  const logs = await AuditLog.find({}).sort({ seq: 1 }).lean();
  let prevHash = '';
  let expectedSeq = 1;
  for (const log of logs) {
    if (log.seq !== expectedSeq) {
      return { valid: false, checked: logs.length, brokenAt: log.seq, reason: `Missing audit entry before sequence ${log.seq}` };
    }
    if (!log.hash) {
      expectedSeq += 1;
      prevHash = log.prevHash ?? '';
      continue;
    }
    const entry = {
      seq: log.seq,
      at: new Date(log.at as Date).toISOString(),
      actor: log.actor,
      action: log.action,
      resource: log.resource ?? {},
      outcome: log.outcome ?? 'success',
      ip: log.ip,
      userAgent: log.userAgent,
      requestId: log.requestId,
      details: log.details ?? {},
    };
    const recomputed = computeHash(entry, log.prevHash ?? '');
    if (recomputed !== log.hash) {
      return { valid: false, checked: logs.length, brokenAt: log.seq, reason: 'Hash mismatch (entry modified)' };
    }
    prevHash = log.hash;
    expectedSeq += 1;
  }
  return { valid: true, checked: logs.length };
}
