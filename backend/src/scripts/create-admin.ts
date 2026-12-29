#!/usr/bin/env node
/**
 * Create or update a Babushka administrator without relying on the bootstrap
 * environment variable.
 *
 * Usage:
 *   BABUSHKA_ADMIN_EMAIL=admin@example.com \
 *   BABUSHKA_ADMIN_PASSWORD='...' \
 *   BABUSHKA_ADMIN_NAME='SOC Admin' \
 *   npm run create-admin
 *
 * The account is created with mustChangePassword=true and is audited.
 */
import { connectDatabase, disconnectDatabase } from '../core/db';
import { config } from '../config';
import { hashPassword } from '../core/crypto';
import { User } from '../models/identity';
import { passwordPolicyIssues } from '../services/authService';
import { recordAudit } from '../services/auditService';

async function main(): Promise<void> {
  const email = (process.env.BABUSHKA_ADMIN_EMAIL ?? '').trim().toLowerCase();
  const password = process.env.BABUSHKA_ADMIN_PASSWORD ?? '';
  const name = (process.env.BABUSHKA_ADMIN_NAME ?? 'Babushka Administrator').trim();
  if (!email || !password) {
    // eslint-disable-next-line no-console
    console.error('BABUSHKA_ADMIN_EMAIL and BABUSHKA_ADMIN_PASSWORD are required.');
    process.exit(2);
  }
  const issues = passwordPolicyIssues(password, email, name);
  if (issues.length > 0) {
    // eslint-disable-next-line no-console
    console.error(`Password does not meet policy:\n- ${issues.join('\n- ')}`);
    process.exit(2);
  }
  await connectDatabase();
  const passwordHash = await hashPassword(password);
  const existing = await User.findOne({ email });
  if (existing) {
    existing.passwordHash = passwordHash;
    existing.role = 'admin';
    existing.active = true;
    existing.mustChangePassword = true;
    existing.failedLoginAttempts = 0;
    existing.lockedUntil = undefined;
    await existing.save();
    // eslint-disable-next-line no-console
    console.log(`Updated administrator ${email}. Password was reset and must be changed at next login.`);
  } else {
    await User.create({
      email,
      name,
      role: 'admin',
      passwordHash,
      active: true,
      mustChangePassword: true,
    });
    // eslint-disable-next-line no-console
    console.log(`Created administrator ${email}. Password must be changed at first login.`);
  }
  await recordAudit({
    action: existing ? 'users.cli_admin_updated' : 'users.cli_admin_created',
    actor: { type: 'system', label: 'create-admin script' },
    resource: { type: 'user', name: email },
    outcome: 'success',
    details: { database: config.mongodbDatabase },
  });
  await disconnectDatabase();
}

main().catch(async (err) => {
  // eslint-disable-next-line no-console
  console.error(err);
  await disconnectDatabase().catch(() => undefined);
  process.exit(1);
});
