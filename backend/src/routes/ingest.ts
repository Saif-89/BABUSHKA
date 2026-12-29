import { Router } from 'express';
import { z } from 'zod';
import { config } from '../config';
import { asyncHandler } from '../core/http';
import { errors } from '../core/errors';
import { requireAuth } from '../middleware/auth';
import { requirePermission } from '../middleware/rbac';
import { validateParams } from '../middleware/validate';
import { ingestLimiter } from '../middleware/rateLimit';
import { webhookAuth, type IngestSource } from '../middleware/webhookAuth';
import { WebhookEvent } from '../models/alerts';
import { ingestAlert } from '../services/alertService';
import { recordAudit } from '../services/auditService';
import { params } from './helpers';

export const ingestRouter = Router();

const sourceParams = z.object({ source: z.enum(['wazuh', 'suricata', 'fail2ban', 'generic']) });

function testFixture(source: IngestSource): Record<string, unknown> {
  const stamp = new Date().toISOString();
  if (source === 'wazuh') {
    return {
      timestamp: stamp,
      agent: { id: '999', name: 'babushka-test-endpoint', ip: '10.99.0.10' },
      manager: { name: 'wazuh.manager' },
      id: `babushka-test-${Date.now()}`,
      rule: {
        level: 10,
        description: 'Babushka synthetic test alert: SSH brute force',
        id: '5712',
        groups: ['authentication_failed', 'sshd'],
        mitre: { id: ['T1110'], tactic: ['Credential Access'] },
      },
      location: '/var/log/auth.log',
      full_log: `${stamp} Failed password for invalid user testuser from 10.99.0.66 port 4242 ssh2`,
      data: { srcip: '10.99.0.66', srcuser: 'testuser' },
    };
  }
  if (source === 'suricata') {
    return {
      timestamp: stamp,
      flow_id: Date.now(),
      in_iface: 'eth0',
      src_ip: '10.99.0.66',
      dest_ip: '10.99.0.20',
      proto: 'TCP',
      dest_port: 22,
      alert: { action: 'allowed', gid: 1, signature_id: 2001219, rev: 20, signature: 'ET SCAN Potential SSH Scan', category: 'Attempted Information Leak', severity: 2 },
    };
  }
  if (source === 'fail2ban') {
    return {
      timestamp: stamp,
      jail: 'sshd',
      action: 'ban',
      ip: '10.99.0.66',
      failures: 7,
      logline: `${stamp} [sshd] Ban 10.99.0.66`,
    };
  }
  return {
    timestamp: stamp,
    source: 'babushka-test',
    title: 'Babushka synthetic generic alert',
    description: 'Synthetic event generated from the Babushka integration test control.',
    severity: 'medium',
    hostname: 'babushka-test-endpoint',
    sourceIp: '10.99.0.66',
  };
}

ingestRouter.post(
  '/test/:source',
  requireAuth,
  requirePermission('test:events'),
  validateParams(sourceParams),
  asyncHandler(async (req, res) => {
    if (!config.ingest.testEventsAllowed) {
      throw errors.forbidden('Synthetic test events are disabled (set BABUSHKA_ALLOW_TEST_EVENTS=true only in a lab)');
    }
    const source = params<{ source: IngestSource }>(req).source;
    const payload = (req.body && Object.keys(req.body as object).length > 0 ? req.body : null) ?? testFixture(source);
    const result = await ingestAlert(source, payload, {
      sourceIp: req.ip,
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
      signatureVerified: true,
      isTest: true,
    });
    await recordAudit({
      action: 'ingest.test_event',
      actor: { type: 'user', userId: req.user?.id, email: req.user?.email, role: req.user?.role },
      resource: { type: 'alert', id: result.alertId },
      outcome: 'success',
      ip: req.ip,
      requestId: req.requestId,
      details: { source, duplicate: result.duplicate },
    });
    res.status(202).json({
      ...result,
      isTest: true,
      message: result.duplicate ? result.message : 'Test event accepted and queued for the normal processing pipeline.',
    });
  }),
);

ingestRouter.post(
  '/:source',
  ingestLimiter,
  validateParams(sourceParams),
  webhookAuth((req) => req.params.source as IngestSource),
  asyncHandler(async (req, res) => {
    const source = params<{ source: IngestSource }>(req).source;
    const webhook = (req as typeof req & { webhook?: { verified: boolean; source: IngestSource } }).webhook;
    const result = await ingestAlert(source, req.body, {
      sourceIp: req.ip,
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
      signatureVerified: webhook?.verified ?? false,
      isTest: false,
    });
    if (result.eventId) {
      await WebhookEvent.updateOne(
        { key: result.eventId },
        { $set: { status: result.duplicate ? 'duplicate' : 'accepted', alertId: result.alertId } },
      ).catch(() => undefined);
    }
    res.status(result.duplicate ? 200 : 202).json(result);
  }),
);
