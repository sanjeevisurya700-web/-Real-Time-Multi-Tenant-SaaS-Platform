import { Router } from 'express';
import { requirePerm } from '../middleware/rbac.js';
import { audit } from '../services/audit.js';
import { emitToOrg } from '../services/realtime.js';
import { h } from '../utils/async.js';
import { notFound } from '../utils/errors.js';
import { pageMeta, parseListQuery } from '../utils/query.js';
import { validate, validId } from '../utils/validate.js';

/**
 * Generic tenant-safe CRUD router. Handlers NEVER reference an org id: scoping is applied by the
 * tenant plugin from the verified token context, and `:id` lookups are therefore automatically
 * "id within MY organization" -> an id belonging to another tenant simply yields 404.
 */
export function crudRouter({ Model, name, perm, createSchema, updateSchema, list, hooks = {}, populate, extra }) {
  const r = Router({ mergeParams: true });
  const NAME = name.toUpperCase();
  const ser = (req, d) => {
    const o = d.toObject ? d.toObject() : d;
    delete o.__v;
    return hooks.serialize ? hooks.serialize(req, o) : o;
  };

  r.get('/', requirePerm(`${perm}:read`), h(async (req, res) => {
    const { filter, sort, page, limit, skip } = parseListQuery(req.query, list);
    const where = hooks.scope ? { $and: [hooks.scope(req), filter] } : filter;
    const q = Model.find(where).sort(sort).skip(skip).limit(limit);
    if (populate) q.populate(populate);
    const [docs, total] = await Promise.all([q.lean(), Model.countDocuments(where)]);
    res.json({ data: docs.map((d) => ser(req, d)), meta: pageMeta(total, page, limit) });
  }));

  extra?.(r);

  r.get('/:id', validId(), requirePerm(`${perm}:read`), h(async (req, res) => {
    const q = Model.findOne(hooks.scope ? { $and: [hooks.scope(req), { _id: req.params.id }] } : { _id: req.params.id });
    if (populate) q.populate(populate);
    const d = await q.lean();
    if (!d) throw notFound(`${name} not found`);
    res.json(ser(req, d));
  }));

  r.post('/', requirePerm(`${perm}:write`), validate(createSchema), h(async (req, res) => {
    const data = hooks.beforeSave ? await hooks.beforeSave(req, req.body, null) : req.body;
    const doc = await Model.create({ ...data, createdBy: req.auth.userId });
    await audit(req, `${NAME}_CREATED`, { resource: name, resourceId: doc._id });
    emitToOrg(req.auth.orgId, `${name}:created`, { id: doc._id, by: req.auth.userId });
    hooks.afterCreate?.(req, doc);
    res.status(201).json(ser(req, doc));
  }));

  r.patch('/:id', validId(), requirePerm(`${perm}:write`), validate(updateSchema), h(async (req, res) => {
    const existing = await Model.findOne({ _id: req.params.id });
    if (!existing) throw notFound(`${name} not found`);
    const data = hooks.beforeSave ? await hooks.beforeSave(req, req.body, existing) : req.body;
    existing.set(data);
    await existing.save();
    await audit(req, `${NAME}_UPDATED`, { resource: name, resourceId: existing._id, meta: { fields: Object.keys(data) } });
    emitToOrg(req.auth.orgId, `${name}:updated`, { id: existing._id, by: req.auth.userId });
    hooks.afterUpdate?.(req, existing, data);
    res.json(ser(req, existing));
  }));

  r.delete('/:id', validId(), requirePerm(`${perm}:delete`), h(async (req, res) => {
    const d = await Model.findOneAndDelete({ _id: req.params.id });
    if (!d) throw notFound(`${name} not found`);
    await audit(req, `${NAME}_DELETED`, { resource: name, resourceId: d._id });
    emitToOrg(req.auth.orgId, `${name}:deleted`, { id: d._id, by: req.auth.userId });
    res.json({ ok: true });
  }));

  return r;
}
