import pino from 'pino';
import { config } from '../config';

const redactPaths = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-api-key"]',
  'req.headers["x-babushka-signature"]',
  'req.headers["x-service-token"]',
  'res.headers["set-cookie"]',
  'password',
  'newPassword',
  'currentPassword',
  'apiKey',
  'secret',
  'token',
  'privateKey',
  '*.password',
  '*.apiKey',
  '*.secret',
  '*.token',
  '*.privateKey',
];

export const logger = pino({
  level: config.logLevel,
  redact: { paths: redactPaths, censor: '[REDACTED]' },
  base: { service: 'babushka-api' },
  timestamp: pino.stdTimeFunctions.isoTime,
});

export type Logger = typeof logger;
