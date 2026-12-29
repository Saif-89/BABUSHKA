import { Alert } from '../models/alerts';
import { logger } from '../core/logger';
import { runAlertWorker, verifyPendingResponseActions } from './alertService';
import { expireStaleExecutions } from './remediationService';

const TICK_MS = 5000;

interface WorkerState {
  running: boolean;
  lastTickAt?: Date;
  lastError?: string;
  alertsProcessed: number;
  verificationChecks: number;
  staleRecovered: number;
}

const workerState: WorkerState = {
  running: false,
  alertsProcessed: 0,
  verificationChecks: 0,
  staleRecovered: 0,
};

let timer: NodeJS.Timeout | null = null;
let ticking = false;
let ticks = 0;

async function recoverStaleAlerts(): Promise<number> {
  const cutoff = new Date(Date.now() - 10 * 60 * 1000);
  const result = await Alert.updateMany(
    { status: 'processing', 'processing.lockedAt': { $lt: cutoff } },
    {
      $set: { status: 'queued', 'processing.lastError': 'Processing lock expired; re-queued by worker' },
      $unset: { 'processing.lockedAt': 1 },
    },
  ).catch((err) => {
    logger.warn({ err }, 'failed to recover stale alerts');
    return { modifiedCount: 0 };
  });
  return result.modifiedCount ?? 0;
}

async function tick(): Promise<void> {
  if (ticking) return;
  ticking = true;
  workerState.lastTickAt = new Date();
  try {
    const recovered = await recoverStaleAlerts();
    workerState.staleRecovered += recovered;
    const processed = await runAlertWorker(5);
    workerState.alertsProcessed += processed;
    ticks += 1;
    if (ticks % 12 === 0) {
      workerState.verificationChecks += await verifyPendingResponseActions();
      await expireStaleExecutions();
    }
    workerState.lastError = undefined;
  } catch (err) {
    workerState.lastError = (err as Error).message;
    logger.warn({ err }, 'worker tick failed');
  } finally {
    ticking = false;
  }
}

export function startWorkers(): void {
  if (timer) return;
  workerState.running = true;
  timer = setInterval(() => void tick(), TICK_MS);
  timer.unref?.();
  void tick();
  logger.info({ intervalMs: TICK_MS }, 'alert worker started');
}

export function stopWorkers(): void {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  workerState.running = false;
}

export function workerStats(): WorkerState & { ticks: number } {
  return { ...workerState, ticks };
}

/** Used by tests and the manual drain endpoint. */
export async function drainQueue(limit = 20): Promise<{ processed: number }> {
  const processed = await runAlertWorker(limit);
  workerState.alertsProcessed += processed;
  return { processed };
}
