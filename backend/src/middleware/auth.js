import { Session, User } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';
import { verifyAccess } from '../services/tokens.js';
import { unauthorized } from '../utils/errors.js';
import { wrap } from '../utils/async.js';

/**
 * Authenticates the access token AND re-validates server-side state on every request:
 *   - signature / expiry / issuer / audience / algorithm pinned (no alg:none, no alg confusion)
 *   - the session (sid) still exists and is not revoked  -> instant token revocation
 *   - the user still exists IN THE TOKEN'S ORG and is active
 *   - role + permissions are loaded fresh from the DB (a demoted user loses rights immediately)
 * req.auth.orgId is the ONLY source of truth for "which tenant is this request for".
 */
export async function loadAuth(token) {
  let p;
  try { p = verifyAccess(token); } catch { throw unauthorized('Invalid or expired token'); }
  const { sub: userId, org: orgId, sid } = p;
  if (!/^[a-f\d]{24}$/i.test(String(orgId)) || !/^[a-f\d]{24}$/i.test(String(sid)) || !/^[a-f\d]{24}$/i.test(String(userId))) throw unauthorized('Malformed token');

  return runWithTenant(orgId, async () => {
    const [session, user] = await Promise.all([
      Session.findOne({ _id: sid, user: userId, revokedAt: { $exists: false }, expiresAt: { $gt: new Date() } }).select('_id'),
      User.findById(userId).populate('role'),
    ]);
    if (!session) throw unauthorized('Session revoked or expired');
    if (!user || user.status !== 'active' || String(user.org) !== String(orgId)) throw unauthorized('User not available');
    return {
      userId: String(user._id), orgId: String(user.org), sid: String(session._id),
      roleId: String(user.role._id), roleName: user.role.name, permissions: user.role.permissions,
      user: { id: String(user._id), name: user.name, email: user.email },
    };
  });
}

export const authenticate = wrap(async (req, _res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!m) throw unauthorized();
  req.auth = await loadAuth(m[1]);
  next();
});
