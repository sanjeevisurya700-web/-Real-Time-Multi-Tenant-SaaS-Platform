import { Router } from 'express';
import { z } from 'zod';
import { Role, User } from '../models/index.js';
import { requirePerm } from '../middleware/rbac.js';
import { audit } from '../services/audit.js';
import { hashPassword } from '../services/orgs.js';
import { notifyUsers } from '../services/notify.js';
import { revokeAllForUser } from '../services/tokens.js';
import { ALL_PERMISSIONS, PERMISSIONS, has, isSuper } from '../permissions.js';
import { h } from '../utils/async.js';
import { badRequest, conflict, forbidden, notFound } from '../utils/errors.js';
import { pageMeta, parseListQuery } from '../utils/query.js';
import { email, objectId, optText, password, text, validate, validId } from '../utils/validate.js';

/** A user may only hand out roles whose permissions are a subset of their own (no privilege escalation). */
const canGrant = (auth, role) => isSuper(auth.permissions) || (!role.permissions.includes('*') && role.permissions.every((p) => has(auth.permissions, p)));
const adminCount = async () => {
  const roles = await Role.find({ permissions: '*' }).select('_id');
  return User.countDocuments({ role: { $in: roles.map((r) => r._id) }, status: 'active' });
};
const publicUser = (u) => ({ id: u._id, name: u.name, email: u.email, status: u.status, role: u.role, lastLoginAt: u.lastLoginAt, createdAt: u.createdAt });

export function usersRouter() {
  const r = Router({ mergeParams: true });

  r.get('/', requirePerm('users:read'), h(async (req, res) => {
    const { filter, sort, page, limit, skip } = parseListQuery(req.query, {
      searchFields: ['name', 'email'],
      filters: [{ param: 'role', type: 'id' }, { param: 'status', type: 'enum', values: ['active', 'suspended'] }],
      sortable: ['name', 'email', 'createdAt', 'lastLoginAt'], defaultSort: ['name', 'asc'],
    });
    const [users, total] = await Promise.all([User.find(filter).sort(sort).skip(skip).limit(limit).populate('role', 'name').lean(), User.countDocuments(filter)]);
    res.json({ data: users.map(publicUser), meta: pageMeta(total, page, limit) });
  }));

  r.post('/', requirePerm('users:write'),
    validate(z.object({ name: text(100), email, password, roleId: objectId }).strict()),
    h(async (req, res) => {
      const role = await Role.findOne({ _id: req.body.roleId });
      if (!role) throw badRequest('Role not found in your organization');
      if (!canGrant(req.auth, role)) throw forbidden('You cannot assign a role with more privileges than your own', 'PRIVILEGE_ESCALATION');
      if (await User.exists({ email: req.body.email })) throw conflict('A user with this email already exists');
      const u = await User.create({ name: req.body.name, email: req.body.email, passwordHash: await hashPassword(req.body.password), role: role._id });
      await audit(req, 'USER_CREATED', { resource: 'user', resourceId: u._id, meta: { role: role.name } });
      notifyUsers(req.auth.orgId, [u._id], { type: 'info', title: 'Welcome!', message: `Your account was created with the ${role.name} role.` }).catch(() => {});
      res.status(201).json(publicUser({ ...u.toObject(), role: { _id: role._id, name: role.name } }));
    }));

  r.patch('/:id', validId(), requirePerm('users:write'),
    validate(z.object({ name: text(100), roleId: objectId, status: z.enum(['active', 'suspended']) }).partial().strict()),
    h(async (req, res) => {
      const u = await User.findOne({ _id: req.params.id }).populate('role');
      if (!u) throw notFound('User not found');
      const self = String(u._id) === req.auth.userId;
      const before = { role: u.role.name, status: u.status };
      const wasAdmin = u.role.permissions.includes('*');
      if (wasAdmin && !isSuper(req.auth.permissions)) throw forbidden('Only an admin can modify an admin', 'PRIVILEGE_ESCALATION');
      let newRole = u.role;
      if (req.body.roleId) {
        newRole = await Role.findOne({ _id: req.body.roleId });
        if (!newRole) throw badRequest('Role not found in your organization');
        if (!canGrant(req.auth, newRole)) throw forbidden('You cannot assign a role with more privileges than your own', 'PRIVILEGE_ESCALATION');
        if (self) throw forbidden('You cannot change your own role');
      }
      if (req.body.status && self) throw forbidden('You cannot change your own status');
      const newStatus = req.body.status || u.status;
      // never leave the org without an active admin
      if (wasAdmin && (newStatus !== 'active' || !newRole.permissions.includes('*')) && (await adminCount()) <= 1) throw badRequest('Cannot remove the last active admin');

      u.role = newRole._id; u.status = newStatus;
      if (req.body.name) u.name = req.body.name;
      await u.save();
      let revoked = 0;
      if (newStatus === 'suspended' || req.body.roleId) revoked = await revokeAllForUser(req.auth.orgId, u._id, req.body.roleId ? 'role_changed' : 'user_suspended');
      await audit(req, 'USER_UPDATED', { resource: 'user', resourceId: u._id, meta: { before, after: { role: newRole.name, status: newStatus }, sessionsRevoked: revoked } });
      res.json(publicUser({ ...u.toObject(), role: { _id: newRole._id, name: newRole.name } }));
    }));

  r.delete('/:id', validId(), requirePerm('users:write'), h(async (req, res) => {
    if (req.params.id === req.auth.userId) throw forbidden('You cannot delete yourself');
    const u = await User.findOne({ _id: req.params.id }).populate('role');
    if (!u) throw notFound('User not found');
    if (u.role.permissions.includes('*') && (!isSuper(req.auth.permissions) || (await adminCount()) <= 1)) throw forbidden('Cannot delete this admin');
    await revokeAllForUser(req.auth.orgId, u._id, 'user_deleted');
    await User.deleteOne({ _id: u._id });
    await audit(req, 'USER_DELETED', { resource: 'user', resourceId: u._id, meta: { email: u.email } });
    res.json({ ok: true });
  }));

  r.post('/:id/revoke-sessions', validId(), requirePerm('sessions:manage'), h(async (req, res) => {
    const u = await User.findOne({ _id: req.params.id });
    if (!u) throw notFound('User not found');
    const n = await revokeAllForUser(req.auth.orgId, u._id, 'admin_revoked');
    await audit(req, 'SESSIONS_REVOKED_BY_ADMIN', { resource: 'user', resourceId: u._id, meta: { revoked: n } });
    res.json({ revoked: n });
  }));

  return r;
}

export function rolesRouter() {
  const r = Router({ mergeParams: true });
  const schema = z.object({ name: text(60), description: optText(300), permissions: z.array(z.enum(ALL_PERMISSIONS)).max(ALL_PERMISSIONS.length) }).strict();

  r.get('/', requirePerm('users:read'), h(async (req, res) => {
    const roles = await Role.find({}).sort({ name: 1 }).lean();
    res.json({ data: roles, catalog: PERMISSIONS });
  }));

  const guard = (req, perms) => {
    if (!isSuper(req.auth.permissions) && !perms.every((p) => has(req.auth.permissions, p))) throw forbidden('You cannot grant permissions you do not hold', 'PRIVILEGE_ESCALATION');
  };

  r.post('/', requirePerm('roles:manage'), validate(schema), h(async (req, res) => {
    guard(req, req.body.permissions);
    if (await Role.exists({ name: req.body.name })) throw conflict('Role name already exists');
    const role = await Role.create({ ...req.body });
    await audit(req, 'ROLE_CREATED', { resource: 'role', resourceId: role._id, meta: { permissions: role.permissions } });
    res.status(201).json(role);
  }));

  r.patch('/:id', validId(), requirePerm('roles:manage'), validate(schema.partial()), h(async (req, res) => {
    const role = await Role.findOne({ _id: req.params.id });
    if (!role) throw notFound('Role not found');
    if (role.permissions.includes('*')) throw forbidden('The Admin role cannot be modified');
    if (req.body.permissions) guard(req, req.body.permissions);
    const before = role.permissions;
    role.set(req.body); await role.save();
    // Permissions are re-read from the DB on every request, so the change applies immediately.
    await audit(req, 'ROLE_UPDATED', { resource: 'role', resourceId: role._id, meta: { before, after: role.permissions } });
    res.json(role);
  }));

  r.delete('/:id', validId(), requirePerm('roles:manage'), h(async (req, res) => {
    const role = await Role.findOne({ _id: req.params.id });
    if (!role) throw notFound('Role not found');
    if (role.isSystem) throw forbidden('System roles cannot be deleted');
    if (await User.exists({ role: role._id })) throw conflict('Role is still assigned to users');
    await Role.deleteOne({ _id: role._id });
    await audit(req, 'ROLE_DELETED', { resource: 'role', resourceId: role._id });
    res.json({ ok: true });
  }));

  return r;
}
