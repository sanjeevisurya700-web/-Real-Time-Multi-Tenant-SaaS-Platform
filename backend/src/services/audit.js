import { AuditLog } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';

export const clientInfo = (req) => ({ ip: req.ip, userAgent: (req.headers['user-agent'] || '').slice(0, 250) });

/**
 * Write an audit entry. Never throws (auditing must not break the request) but logs failures.
 * The org comes from the verified identity, not from request input.
 */
export async function audit(req, action, { status = 'success', resource, resourceId, meta, orgId, actor, actorEmail } = {}) {
  try {
    const a = req?.auth;
    await runWithTenant(orgId || a.orgId, () =>
      AuditLog.create({
        action, status, resource,
        resourceId: resourceId ? String(resourceId) : undefined,
        actor: actor ?? a?.userId,
        actorEmail: actorEmail ?? a?.user?.email,
        meta,
        ...(req ? clientInfo(req) : {}),
      })
    );
  } catch (e) {
    console.error('[audit] failed to write', action, e.message);
  }
}
