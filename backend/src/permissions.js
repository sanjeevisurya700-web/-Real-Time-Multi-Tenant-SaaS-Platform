// Catalogue of permissions. Roles are defined PER ORGANIZATION and store a subset of these.
export const PERMISSIONS = {
  'employees:read': 'View employees',
  'employees:write': 'Create / edit employees',
  'employees:delete': 'Delete employees',
  'employees:salary': 'See and edit salary data',
  'projects:read': 'View projects',
  'projects:write': 'Create / edit projects',
  'projects:delete': 'Delete projects',
  'finance:read': 'View financial records',
  'finance:write': 'Create / edit financial records',
  'finance:delete': 'Delete financial records',
  'finance:approve': 'Approve / reject financial records',
  'documents:read': 'View & download documents',
  'documents:write': 'Upload / edit documents',
  'documents:delete': 'Delete documents',
  'users:read': 'View users',
  'users:write': 'Create / edit / suspend users',
  'roles:manage': 'Manage roles & permissions',
  'audit:read': 'Read audit logs',
  'sessions:manage': "Revoke other users' sessions",
};
export const ALL_PERMISSIONS = Object.keys(PERMISSIONS);

export const DEFAULT_ROLES = {
  Admin: ['*'],
  Manager: [
    'employees:read', 'employees:write', 'projects:read', 'projects:write', 'projects:delete',
    'documents:read', 'documents:write', 'finance:read', 'users:read',
  ],
  Finance: ['employees:read', 'finance:read', 'finance:write', 'finance:approve', 'documents:read', 'documents:write', 'projects:read'],
  Employee: ['employees:read', 'projects:read', 'documents:read'],
};

export const has = (perms, p) => perms.includes('*') || perms.includes(p);
export const isSuper = (perms) => perms.includes('*');
