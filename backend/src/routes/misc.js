import { Router } from 'express';
import { AuditLog, DocumentFile, Employee, FinancialRecord, Notification, Organization, Project, User } from '../models/index.js';
import { requirePerm } from '../middleware/rbac.js';
import { h } from '../utils/async.js';
import { notFound } from '../utils/errors.js';
import { pageMeta, parseListQuery } from '../utils/query.js';
import { has } from '../permissions.js';
import { validId } from '../utils/validate.js';

export function auditRouter() {
  const r = Router({ mergeParams: true });
  r.get('/', requirePerm('audit:read'), h(async (req, res) => {
    const { filter, sort, page, limit, skip } = parseListQuery(req.query, {
      searchFields: ['action', 'actorEmail', 'resource', 'resourceId'],
      filters: [
        { param: 'action', type: 'string' }, { param: 'status', type: 'enum', values: ['success', 'denied', 'failure'] },
        { param: 'actor', type: 'id' }, { param: 'resource', type: 'string' },
        { param: 'from', field: 'createdAt', type: 'date', op: 'gte' }, { param: 'to', field: 'createdAt', type: 'date', op: 'lte' },
      ],
      sortable: ['createdAt', 'action'], defaultSort: ['createdAt', 'desc'],
    });
    const [data, total] = await Promise.all([AuditLog.find(filter).sort(sort).skip(skip).limit(limit).select('-__v').lean(), AuditLog.countDocuments(filter)]);
    res.json({ data, meta: pageMeta(total, page, limit) });
  }));
  return r;
}

export function notificationsRouter() {
  const r = Router({ mergeParams: true });
  // Notifications are strictly per-user (and per-tenant via the plugin).
  r.get('/', h(async (req, res) => {
    const { sort, page, limit, skip } = parseListQuery(req.query, { sortable: ['createdAt'], defaultSort: ['createdAt', 'desc'] });
    const f = req.query.unread === 'true' ? { user: req.auth.userId, readAt: { $exists: false } } : { user: req.auth.userId };
    const [data, total, unread] = await Promise.all([
      Notification.find(f).sort(sort).skip(skip).limit(limit).select('-__v').lean(),
      Notification.countDocuments(f),
      Notification.countDocuments({ user: req.auth.userId, readAt: { $exists: false } }),
    ]);
    res.json({ data, unread, meta: pageMeta(total, page, limit) });
  }));
  r.post('/read-all', h(async (req, res) => {
    await Notification.updateMany({ user: req.auth.userId, readAt: { $exists: false } }, { readAt: new Date() });
    res.json({ ok: true });
  }));
  r.post('/:id/read', validId(), h(async (req, res) => {
    const n = await Notification.findOneAndUpdate({ _id: req.params.id, user: req.auth.userId }, { readAt: new Date() }, { new: true });
    if (!n) throw notFound('Notification not found');
    res.json(n);
  }));
  return r;
}

export function dashboardRouter() {
  const r = Router({ mergeParams: true });
  r.get('/', h(async (req, res) => {
    const p = req.auth.permissions;
    const org = await Organization.findById(req.auth.orgId).select('name slug');
    const out = { org: { id: org._id, name: org.name, slug: org.slug } };
    const jobs = [];
    if (has(p, 'employees:read')) jobs.push(Employee.countDocuments({}).then((n) => (out.employees = n)));
    if (has(p, 'projects:read')) jobs.push(Project.countDocuments({}).then((n) => (out.projects = n)), Project.countDocuments({ status: 'active' }).then((n) => (out.activeProjects = n)));
    if (has(p, 'finance:read')) jobs.push(FinancialRecord.countDocuments({ status: 'pending' }).then((n) => (out.pendingFinance = n)));
    if (has(p, 'documents:read')) jobs.push(DocumentFile.countDocuments({}).then((n) => (out.documents = n)));
    if (has(p, 'users:read')) jobs.push(User.countDocuments({}).then((n) => (out.users = n)));
    await Promise.all(jobs);
    res.json(out);
  }));
  return r;
}
