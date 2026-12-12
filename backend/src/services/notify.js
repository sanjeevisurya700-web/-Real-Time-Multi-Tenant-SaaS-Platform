import { Notification, Role, User } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';
import { emitToUser } from './realtime.js';

/** Persist + push a notification to specific users of ONE organization. */
export async function notifyUsers(orgId, userIds, { type = 'info', title, message, data }) {
  const ids = [...new Set(userIds.map(String))];
  await runWithTenant(orgId, async () => {
    for (const uid of ids) {
      const n = await Notification.create({ user: uid, type, title, message, data });
      emitToUser(orgId, uid, 'notification', n.toObject());
    }
  });
}

/** Notify every user in the org whose role grants `permission` (or is super-admin). */
export async function notifyByPermission(orgId, permission, payload) {
  const ids = await runWithTenant(orgId, async () => {
    const roles = await Role.find({ permissions: { $in: ['*', permission] } }).select('_id');
    const users = await User.find({ role: { $in: roles.map((r) => r._id) }, status: 'active' }).select('_id');
    return users.map((u) => u._id);
  });
  await notifyUsers(orgId, ids, payload);
}
