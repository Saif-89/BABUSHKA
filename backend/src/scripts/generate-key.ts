#!/usr/bin/env node
/**
 * Generate a 32-byte AES key for APP_ENCRYPTION_KEY.
 * Usage: npm run keygen
 */
import crypto from 'node:crypto';

const key = crypto.randomBytes(32).toString('base64');
// eslint-disable-next-line no-console
console.log(`APP_ENCRYPTION_KEY=${key}`);
