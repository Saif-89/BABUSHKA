import http from 'node:http';
import { createApp } from './app';
import { config } from './config';
import { logger } from './core/logger';
import { connectDatabase, disconnectDatabase } from './core/db';
import { ensureIntegrationDocuments } from './integrations/service';
import { ensureBootstrapAdmin } from './services/authService';
import { startScheduler, stopScheduler } from './services/schedulerService';
import { startWorkers, stopWorkers } from './services/workerService';

async function bootstrap(): Promise<void> {
  await connectDatabase();
  await ensureIntegrationDocuments();
  await ensureBootstrapAdmin();

  const app = createApp();
  const server = http.createServer(app);
  server.requestTimeout = 300_000;
  server.headersTimeout = 305_000;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, () => resolve());
  });
  logger.info(
    {
      port: config.port,
      env: config.nodeEnv,
      publicOrigin: config.publicOrigin,
      scheduler: config.scheduler.enabled,
      remediationExecution: config.remediation.enabled,
    },
    'babushka api listening',
  );

  startWorkers();
  startScheduler();

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');
    stopScheduler();
    stopWorkers();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      setTimeout(resolve, 15_000).unref();
    });
    await disconnectDatabase().catch((err) => logger.warn({ err }, 'database disconnect failed'));
    process.exit(0);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('unhandledRejection', (reason) => {
    logger.error({ reason }, 'unhandled promise rejection');
  });
  process.on('uncaughtException', (err) => {
    logger.fatal({ err }, 'uncaught exception');
    void shutdown('uncaughtException');
  });
}

bootstrap().catch((err) => {
  logger.fatal({ err }, 'failed to start babushka api');
  process.exit(1);
});
