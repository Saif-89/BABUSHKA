import type { Role } from '../models/identity';

export type Permission =
  | 'assets:read'
  | 'assets:write'
  | 'alerts:read'
  | 'alerts:retry'
  | 'incidents:read'
  | 'incidents:write'
  | 'incidents:respond'
  | 'decisions:read'
  | 'decisions:write'
  | 'dfir:read'
  | 'dfir:collect'
  | 'findings:read'
  | 'findings:write'
  | 'assessments:read'
  | 'assessments:run'
  | 'hunting:read'
  | 'hunting:run'
  | 'hunting:triage'
  | 'intel:read'
  | 'intel:sync'
  | 'ai:read'
  | 'ai:analyze'
  | 'remediation:read'
  | 'remediation:propose'
  | 'remediation:approve'
  | 'remediation:execute'
  | 'integrations:read'
  | 'integrations:write'
  | 'integrations:test'
  | 'audit:read'
  | 'users:manage'
  | 'settings:read'
  | 'settings:write'
  | 'test:events';

const READ_ONLY: Permission[] = [
  'assets:read',
  'alerts:read',
  'incidents:read',
  'decisions:read',
  'dfir:read',
  'findings:read',
  'assessments:read',
  'hunting:read',
  'intel:read',
  'ai:read',
  'remediation:read',
  'integrations:read',
  'settings:read',
];

const ANALYST: Permission[] = [
  ...READ_ONLY,
  'alerts:retry',
  'incidents:write',
  'incidents:respond',
  'decisions:write',
  'dfir:collect',
  'findings:write',
  'assessments:run',
  'hunting:run',
  'hunting:triage',
  'intel:sync',
  'ai:analyze',
  'remediation:propose',
  'remediation:approve',
  'test:events',
];

const OPERATOR: Permission[] = [
  ...READ_ONLY,
  'assets:write',
  'assessments:run',
  'remediation:execute',
  'integrations:test',
  'test:events',
];

const ADMIN: Permission[] = [
  ...new Set<Permission>([...ANALYST, ...OPERATOR, 'remediation:execute', 'integrations:write', 'audit:read', 'users:manage', 'settings:write']),
];

export const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  viewer: [...READ_ONLY],
  analyst: ANALYST,
  operator: OPERATOR,
  admin: ADMIN,
};

export function hasPermission(role: Role, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}

export function permissionsFor(role: Role): Permission[] {
  return ROLE_PERMISSIONS[role] ?? [];
}
