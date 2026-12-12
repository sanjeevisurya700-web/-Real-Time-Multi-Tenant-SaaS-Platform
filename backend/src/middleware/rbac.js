import { audit } from '../services/audit.js';
import { has } from '../permissions.js';
import { forbidden } from '../utils/errors.js';

/** Require ALL listed permissions (evaluated against the role loaded fresh from the DB). */
export const requirePerm = (...perms) => async (req, _res, next) => {
  if (perms.every((p) => has(req.auth.permissions, p))) return next();
  await audit(req, 'PERMISSION_DENIED', { status: 'denied', meta: { required: perms, path: req.originalUrl.split('?')[0], method: req.method } });
  next(forbidden('You do not have permission to perform this action', 'MISSING_PERMISSION'));
};
