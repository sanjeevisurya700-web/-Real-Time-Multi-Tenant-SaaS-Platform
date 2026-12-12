import { runWithTenant } from '../models/plugins/tenant.js';

/** Plain async handler -> forwards rejections to the error middleware. */
export const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/**
 * Tenant-scoped handler. Re-enters the AsyncLocalStorage tenant context using the org id
 * that came from the VERIFIED token (req.auth.orgId) - never from client input.
 */
export const h = (fn) => (req, res, next) =>
  Promise.resolve(runWithTenant(req.auth.orgId, () => fn(req, res, next))).catch(next);
