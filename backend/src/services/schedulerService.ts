import cron, { type ScheduledTask } from 'node-cron';
import { config } from '../config';
import { logger } from '../core/logger';
import { Alert, WebhookEvent } from '../models/alerts';
import { WorkflowExecution } from '../models/platform';
import { Session } from '../models/identity';
import { testAllIntegrations, resolveIntegration } from '../integrations/service';
import { startAssessment } from './assessmentService';
import { startHunt } from './huntingService';
import { syncIntelSource } from './intelService';
import { expireStaleExecutions } from './remediationService';
import { recordAudit } from './auditService';

export type JobName = 'assessment' | 'hunting' | 'intel-sync' | 'integration-health' | 'retention';

interface JobState {
  name: JobName;
  expression: string;
  enabled: boolean;
  running: boolean;
  lastRunAt?: Date;
  lastOutcome?: 'success' | 'failure' | 'skipped';
  lastError?: string;
  lastSummary?: string;
}

const tasks = new Map<JobName, ScheduledTask>();
const state = new Map<JobName, JobState>();

function update(name: JobName, values: Partial<JobState>): void {
  const current = state.get(name);
  if (current) state.set(name, { ...current, ...values });
}

async function runJob(name: JobName, fn: () => Promise<string>): Promise<void> {
  const current = state.get(name);
  if (current?.running) {
    logger.warn({ job: name }, 'scheduler job still running; skipping overlap');
    return;
  }
  update(name, { running: true, lastRunAt: new Date() });
  try {
    const summary = await fn();
    update(name, { running: false, lastOutcome: 'success', lastSummary: summary, lastError: undefined });
    logger.info({ job: name, summary }, 'scheduler job completed');
  } catch (err) {
    const message = (err as Error).message.slice(0, 500);
    update(name, { running: false, lastOutcome: 'failure', lastError: message });
    logger.warn({ job: name, err }, 'scheduler job failed');
    await recordAudit({
      action: `scheduler.${name}.failed`,
      actor: { type: 'system', label: 'scheduler' },
      outcome: 'failure',
      details: { error: message },
    });
  }
}

async function assessmentJob(): Promise<string> {
  const result = await startAssessment({ trigger: 'scheduled' });
  return `assessment ${result.runId} started with ${result.sources.join(', ')}`;
}

async function huntingJob(): Promise<string> {
  const result = await startHunt({ trigger: 'scheduled' });
  return `hunt ${result.runId} started with ${result.scenarios.join(', ')}`;
}

async function intelJob(): Promise<string> {
  const summaries: string[] = [];
  for (const source of ['otx', 'taxii'] as const) {
    const resolved = await resolveIntegration(source);
    if (!resolved.enabled) {
      summaries.push(`${source}: disabled`);
      continue;
    }
    if (!resolved.configured) {
      summaries.push(`${source}: not configured (${resolved.missing.join(', ')})`);
      continue;
    }
    try {
      const result = await syncIntelSource(source, { maxPages: 5 });
      summaries.push(`${source}: ${result.created} created, ${result.updated} updated, ${result.errors.length} errors`);
    } catch (err) {
      summaries.push(`${source}: failed (${(err as Error).message.slice(0, 120)})`);
    }
  }
  return summaries.join('; ');
}

async function healthJob(): Promise<string> {
  const results = await testAllIntegrations();
  const connected = results.filter((result) => result.state === 'connected').length;
  return `${connected}/${results.length} integrations connected`;
}

async function retentionJob(): Promise<string> {
  const now = Date.now();
  const alertCutoff = new Date(now - config.retention.alertDays * 24 * 60 * 60 * 1000);
  const workflowCutoff = new Date(now - config.retention.workflowDays * 24 * 60 * 60 * 1000);
  const webhookCutoff = new Date(now - 30 * 24 * 60 * 60 * 1000);
  await expireStaleExecutions();
  const [alerts, workflows, webhooks] = await Promise.all([
    Alert.deleteMany({ timestamp: { $lt: alertCutoff }, isTest: true }),
    WorkflowExecution.deleteMany({ createdAt: { $lt: workflowCutoff } }),
    WebhookEvent.deleteMany({ receivedAt: { $lt: webhookCutoff } }),
  ]);
  await Session.deleteMany({ expiresAt: { $lt: new Date(now - 7 * 24 * 60 * 60 * 1000) } });
  return `${alerts.deletedCount} test alerts, ${workflows.deletedCount} workflow executions, ${webhooks.deletedCount} webhook records pruned`;
}

const JOBS: Array<{ name: JobName; expression: string; fn: () => Promise<string> }> = [
  { name: 'assessment', expression: config.scheduler.assessmentCron, fn: assessmentJob },
  { name: 'hunting', expression: config.scheduler.huntingCron, fn: huntingJob },
  { name: 'intel-sync', expression: config.scheduler.intelSyncCron, fn: intelJob },
  { name: 'integration-health', expression: config.scheduler.healthCron, fn: healthJob },
  { name: 'retention', expression: '30 4 * * *', fn: retentionJob },
];

export function startScheduler(): void {
  if (!config.scheduler.enabled) {
    logger.info('scheduler disabled by configuration');
    return;
  }
  for (const job of JOBS) {
    if (!cron.validate(job.expression)) {
      logger.error({ job: job.name, expression: job.expression }, 'invalid cron expression; job not scheduled');
      continue;
    }
    if (tasks.has(job.name)) continue;
    const task = cron.schedule(job.expression, () => void runJob(job.name, job.fn), {
      timezone: config.scheduler.timezone,
    });
    tasks.set(job.name, task);
    state.set(job.name, {
      name: job.name,
      expression: job.expression,
      enabled: true,
      running: false,
    });
    logger.info({ job: job.name, expression: job.expression, timezone: config.scheduler.timezone }, 'scheduler job registered');
  }
}

export function stopScheduler(): void {
  for (const task of tasks.values()) {
    try {
      task.stop();
    } catch {
      /* ignore */
    }
  }
  tasks.clear();
  for (const [name, job] of state.entries()) state.set(name, { ...job, enabled: false });
}

export function schedulerState(): Record<string, unknown> {
  return {
    enabled: config.scheduler.enabled,
    timezone: config.scheduler.timezone,
    jobs: [...state.values()].map((job) => {
      const task = tasks.get(job.name);
      let nextRunAt: Date | null = null;
      try {
        const next = task?.getNextRun();
        nextRunAt = next ?? null;
      } catch {
        nextRunAt = null;
      }
      return { ...job, nextRunAt };
    }),
  };
}

export async function runJobNow(name: JobName): Promise<string> {
  const job = JOBS.find((entry) => entry.name === name);
  if (!job) throw new Error(`Unknown scheduler job: ${name}`);
  await runJob(name, job.fn);
  const current = state.get(name);
  if (current?.lastOutcome === 'failure') throw new Error(current.lastError ?? 'Job failed');
  return current?.lastSummary ?? 'Job completed';
}
