import { z } from 'zod';
import { FinancialRecord, Project } from '../models/index.js';
import { requirePerm } from '../middleware/rbac.js';
import { audit } from '../services/audit.js';
import { notifyUsers } from '../services/notify.js';
import { emitToOrg } from '../services/realtime.js';
import { h } from '../utils/async.js';
import { badRequest, forbidden, notFound } from '../utils/errors.js';
import { objectId, optText, text, validId } from '../utils/validate.js';
import { crudRouter } from './crud.js';

const base = {
  type: z.enum(['income', 'expense']), category: text(80), description: optText(500),
  amount: z.number().min(0).max(1e12), currency: z.string().length(3).toUpperCase(),
  date: z.coerce.date(), project: objectId.nullable(),
};
const createSchema = z.object({
  type: base.type, category: base.category, amount: base.amount, description: base.description.optional(),
  currency: base.currency.optional(), date: base.date.optional(), project: base.project.optional(),
}).strict();
// `status` is deliberately NOT editable here: it only changes via approve/reject endpoints.
const updateSchema = z.object(base).partial().strict();

export const financeRouter = () =>
  crudRouter({
    Model: FinancialRecord, name: 'finance', perm: 'finance', createSchema, updateSchema,
    list: {
      searchFields: ['category', 'description'],
      filters: [
        { param: 'type', type: 'enum', values: ['income', 'expense'] },
        { param: 'status', type: 'enum', values: ['pending', 'approved', 'rejected'] },
        { param: 'category', type: 'string' }, { param: 'project', type: 'id' },
        { param: 'minAmount', field: 'amount', type: 'number', op: 'gte' }, { param: 'maxAmount', field: 'amount', type: 'number', op: 'lte' },
        { param: 'from', field: 'date', type: 'date', op: 'gte' }, { param: 'to', field: 'date', type: 'date', op: 'lte' },
      ],
      sortable: ['date', 'amount', 'category', 'status', 'createdAt'], defaultSort: ['date', 'desc'],
    },
    hooks: {
      beforeSave: async (_req, data, existing) => {
        if (existing && existing.status !== 'pending') throw badRequest('Decided records are immutable');
        if (data.project && !(await Project.exists({ _id: data.project }))) throw badRequest('Project not found in your organization');
        return data;
      },
    },
    extra: (r) => {
      r.get('/summary', requirePerm('finance:read'), h(async (req, res) => {
        const rows = await FinancialRecord.aggregate([
          { $match: { status: 'approved' } },
          { $group: { _id: '$type', total: { $sum: '$amount' }, count: { $sum: 1 } } },
        ]);
        const get = (t) => rows.find((x) => x._id === t) || { total: 0, count: 0 };
        res.json({ income: get('income').total, expense: get('expense').total, net: get('income').total - get('expense').total, counts: { income: get('income').count, expense: get('expense').count } });
      }));

      const decide = (action, status) =>
        r.post(`/:id/${action}`, validId(), requirePerm('finance:approve'), h(async (req, res) => {
          const rec = await FinancialRecord.findOne({ _id: req.params.id });
          if (!rec) throw notFound('Record not found');
          if (rec.status !== 'pending') throw badRequest('Record already decided');
          if (String(rec.createdBy) === req.auth.userId) throw forbidden('Separation of duties: you cannot decide your own record', 'SEPARATION_OF_DUTIES');
          rec.set({ status, decidedBy: req.auth.userId, decidedAt: new Date() });
          await rec.save();
          await audit(req, `FINANCE_${action.toUpperCase()}`, { resource: 'finance', resourceId: rec._id, meta: { amount: rec.amount, type: rec.type } });
          emitToOrg(req.auth.orgId, 'finance:updated', { id: rec._id });
          if (rec.createdBy) notifyUsers(req.auth.orgId, [rec.createdBy], { type: 'finance', title: `Record ${status}`, message: `Your ${rec.type} "${rec.category}" (${rec.amount} ${rec.currency}) was ${status}`, data: { recordId: rec._id } }).catch(() => {});
          res.json(rec);
        }));
      decide('approve', 'approved');
      decide('reject', 'rejected');
    },
  });
