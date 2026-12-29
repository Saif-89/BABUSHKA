import express, { type NextFunction, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import { config } from './config';
import { logger } from './core/logger';
import { requestIdMiddleware } from './middleware/requestId';
import { securityHeaders, mongoSanitizeBody } from './middleware/security';
import { globalLimiter } from './middleware/rateLimit';
import { requireCsrf } from './middleware/rbac';
import { errorHandler, notFoundHandler } from './middleware/error';
import { authRouter, usersRouter } from './routes/auth';
import { alertsRouter, incidentsRouter } from './routes/alerts';
import { assetsRouter } from './routes/assets';
import { assessmentsRouter, findingsRouter } from './routes/findings';
import { huntingRouter } from './routes/hunting';
import { intelRouter } from './routes/intel';
import { aiRouter } from './routes/ai';
import { remediationRouter } from './routes/remediation';
import { integrationsRouter } from './routes/integrations';
import { auditRouter, dashboardRouter, operationsRouter, settingsRouter, workflowsRouter } from './routes/admin';
import { ingestRouter } from './routes/ingest';
import { orchestrationRouter } from './routes/orchestration';
import { decisionsRouter } from './routes/decisions';
import { dfirRouter } from './routes/dfir';
import { vulnerabilitiesRouter, complianceRouter } from './routes/vulnerabilities';
import { platformHealth, readiness } from './services/healthService';

function trustProxySetting(): boolean | number | string {
  const raw = config.trustProxy.trim();
  if (raw === 'true') return true;
  if (raw === 'false' || raw === '') return false;
  const numeric = Number(raw);
  return Number.isFinite(numeric) ? numeric : raw;
}

function accessLog(req: Request, res: Response, next: NextFunction): void {
  const started = Date.now();
  res.on('finish', () => {
    const path = req.originalUrl.split('?')[0];
    const level = res.statusCode >= 500 ? 'warn' : 'debug';
    logger[level](
      {
        method: req.method,
        path,
        status: res.statusCode,
        durationMs: Date.now() - started,
        requestId: req.requestId,
        userId: req.user?.id,
      },
      'request',
    );
  });
  next();
}

function cors(req: Request, res: Response, next: NextFunction): void {
  const origin = req.headers.origin;
  if (origin) {
    const allowed = new Set([config.publicOrigin, ...config.allowedOrigins].map((value) => value.replace(/\/$/, '')));
    if (allowed.has(origin.replace(/\/$/, ''))) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Babushka-Csrf, Authorization, X-Service-Token, X-Babushka-Signature, X-Babushka-Timestamp');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    }
  }
  if (req.method === 'OPTIONS') {
    res.status(204).send();
    return;
  }
  next();
}

export function createApp(): express.Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', trustProxySetting());
  app.set('etag', false);

  app.use(requestIdMiddleware);
  app.use(securityHeaders);
  app.use(cors);
  app.use(accessLog);

  app.use(
    express.json({
      limit: '2mb',
      verify: (req, _res, buf) => {
        (req as Request & { rawBody?: Buffer }).rawBody = Buffer.from(buf);
      },
    }),
  );
  app.use(express.urlencoded({ extended: false, limit: '256kb' }));
  app.use(cookieParser());
  app.use(mongoSanitizeBody);

  // Liveness and readiness are unauthenticated and rate-limit exempt.
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'babushka-api', version: '1.0.0', uptimeSeconds: Math.round(process.uptime()) });
  });
  app.get('/ready', async (_req, res) => {
    const result = await readiness();
    res.status(result.ready ? 200 : 503).json(result);
  });

  app.use('/api', globalLimiter);

  app.get('/api/v1/health', async (_req, res) => {
    const health = await platformHealth();
    res.status(health.status === 'ok' ? 200 : 503).json(health);
  });

  // Cross-site request forgery protection for cookie-authenticated mutations.
  app.use('/api/v1', requireCsrf);

  app.use('/api/v1/auth', authRouter);
  app.use('/api/v1/users', usersRouter);
  app.use('/api/v1/dashboard', dashboardRouter);
  app.use('/api/v1/alerts', alertsRouter);
  app.use('/api/v1/incidents', incidentsRouter);
  app.use('/api/v1/assets', assetsRouter);
  app.use('/api/v1/findings', findingsRouter);
  app.use('/api/v1/assessments', assessmentsRouter);
  app.use('/api/v1/hunting', huntingRouter);
  app.use('/api/v1/intel', intelRouter);
  app.use('/api/v1/ai', aiRouter);
  app.use('/api/v1/remediation', remediationRouter);
  app.use('/api/v1/integrations', integrationsRouter);
  app.use('/api/v1/audit', auditRouter);
  app.use('/api/v1/workflows', workflowsRouter);
  app.use('/api/v1/settings', settingsRouter);
  app.use('/api/v1/operations', operationsRouter);
  app.use('/api/v1/ingest', ingestRouter);
  app.use('/api/v1/orchestration', orchestrationRouter);
  app.use('/api/v1/decisions', decisionsRouter);
  app.use('/api/v1/dfir', dfirRouter);
  app.use('/api/v1/vulnerabilities', vulnerabilitiesRouter);
  app.use('/api/v1/compliance', complianceRouter);

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
