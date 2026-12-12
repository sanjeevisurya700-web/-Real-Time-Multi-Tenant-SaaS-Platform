import { audit } from '../services/audit.js';
import { notifyByPermission } from '../services/notify.js';
import { emitToOrg } from '../services/realtime.js';
import { revokeSession } from '../services/tokens.js';
import { config } from '../config.js';
import { HttpError } from '../utils/errors.js';

/**
 * CROSS-TENANT REQUEST GUARD  (layer 2 of 3 - see README "Defence in depth")
 *
 * The caller's tenant is whatever the VERIFIED JWT + live DB record say (req.auth.orgId).
 * Anything in the request that names a tenant - URL param, query string, JSON body, multipart
 * fields, x-org-id / x-tenant-id headers - is treated as a CLAIM and must equal the real tenant.
 * A mismatch (or a non-string value like {"$ne":null}) => 403, audit log, real-time alert to the
 * org's admins, and a strike counter that eventually revokes the offending session.
 */
const ORG_KEYS = new Set(['org', 'orgid', 'org_id', 'organization', 'organizationid', 'organization_id', 'tenant', 'tenantid', 'tenant_id']);
const strikes = new Map(); // sid -> [timestamps]

function collect(obj, path, out, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 6) return;
  for (const [k, v] of Object.entries(obj)) {
    if (ORG_KEYS.has(k.toLowerCase())) out.push({ where: `${path}.${k}`, value: v });
    if (v && typeof v === 'object') collect(v, `${path}.${k}`, out, depth + 1);
  }
}

export function findTenantClaims(req) {
  const claims = [];
  if (req.params?.orgId !== undefined) claims.push({ where: 'path.orgId', value: req.params.orgId });
  collect(req.query, 'query', claims);
  collect(req.body, 'body', claims);
  for (const hdr of ['x-org-id', 'x-tenant-id']) if (req.headers[hdr] !== undefined) claims.push({ where: `header.${hdr}`, value: req.headers[hdr] });
  return claims;
}

export async function assertTenant(req) {
  const own = req.auth.orgId;
  const bad = findTenantClaims(req).filter((c) => typeof c.value !== 'string' || c.value !== own);
  if (!bad.length) return;

  const attempted = bad.map((b) => ({ where: b.where, value: typeof b.value === 'string' ? b.value.slice(0, 64) : '[non-string]' }));
  await audit(req, 'SECURITY_CROSS_TENANT_ATTEMPT', {
    status: 'denied', resource: 'tenant', meta: { method: req.method, path: req.originalUrl.split('?')[0], attempted, ownOrg: own },
  });
  notifyByPermission(own, 'audit:read', {
    type: 'security', title: 'Cross-tenant access attempt blocked',
    message: `${req.auth.user.email} tried to reach another organization (${attempted[0].where}).`,
    data: { userId: req.auth.userId, attempted },
  }).catch(() => {});
  emitToOrg(own, 'security:alert', { kind: 'cross_tenant', by: req.auth.user.email, at: new Date() });

  // strike counter -> automatic session revocation
  const now = Date.now();
  const arr = (strikes.get(req.auth.sid) || []).filter((t) => now - t < 10 * 60 * 1000);
  arr.push(now);
  strikes.set(req.auth.sid, arr);
  if (arr.length >= config.crossTenantStrikeLimit) {
    strikes.delete(req.auth.sid);
    await revokeSession(own, req.auth.sid, 'repeated_cross_tenant_attempts');
    await audit(req, 'SESSION_AUTO_REVOKED', { status: 'success', resource: 'session', resourceId: req.auth.sid, meta: { reason: 'repeated_cross_tenant_attempts' } });
  }
  throw new HttpError(403, 'TENANT_MISMATCH', 'You do not have access to this organization');
}

export const tenantGuard = (req, _res, next) => assertTenant(req).then(() => next(), next);
