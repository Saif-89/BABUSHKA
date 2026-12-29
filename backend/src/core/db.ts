import mongoose from 'mongoose';
import { config } from '../config';
import { logger } from './logger';

// strictQuery drops unknown paths from filters. Do NOT enable Mongoose's
// `sanitizeFilter`: it wraps every trusted server-side `$in`/`$lt`/`$exists`
// operator in `$eq`, which breaks casting. Untrusted input is stripped and
// validated by Zod at the route boundary, and filters are built from scalar
// values rather than spreading request objects into queries.
mongoose.set('strictQuery', true);

export async function connectDatabase(uri = config.mongodbUri): Promise<typeof mongoose> {
  if (mongoose.connection.readyState === 1) return mongoose;
  mongoose.connection.on('connected', () => logger.info({ database: config.mongodbDatabase }, 'mongodb connected'));
  mongoose.connection.on('disconnected', () => logger.warn('mongodb disconnected'));
  mongoose.connection.on('error', (err) => logger.error({ err }, 'mongodb error'));
  await mongoose.connect(uri, {
    dbName: config.mongodbDatabase,
    serverSelectionTimeoutMS: 10000,
    maxPoolSize: 20,
    retryWrites: true,
  });
  return mongoose;
}

export async function disconnectDatabase(): Promise<void> {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
}

export function databaseReady(): boolean {
  return mongoose.connection.readyState === 1;
}
