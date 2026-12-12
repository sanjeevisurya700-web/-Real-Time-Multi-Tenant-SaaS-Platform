import { z } from 'zod';
import { Project, User } from '../models/index.js';
import { notifyUsers } from '../services/notify.js';
import { badRequest } from '../utils/errors.js';
import { objectId, optText, text } from '../utils/validate.js';
import { crudRouter } from './crud.js';

const base = {
  name: text(120), description: optText(2000), status: z.enum(['planning', 'active', 'on_hold', 'completed']),
  owner: objectId, members: z.array(objectId).max(100), budget: z.number().min(0).max(1e12),
  startDate: z.coerce.date(), endDate: z.coerce.date(), tags: z.array(text(40)).max(20),
};
const createSchema = z.object({
  name: base.name, description: base.description.optional(), status: base.status.optional(), owner: base.owner.optional(),
  members: base.members.optional(), budget: base.budget.optional(), startDate: base.startDate.optional(),
  endDate: base.endDate.optional(), tags: base.tags.optional(),
}).strict();
const updateSchema = z.object(base).partial().strict();

/** Referenced users must belong to the SAME organization (cross-reference IDOR protection). */
async function checkRefs(data) {
  const ids = [...new Set([...(data.members || []), ...(data.owner ? [data.owner] : [])])];
  if (!ids.length) return;
  const n = await User.countDocuments({ _id: { $in: ids } }); // tenant plugin scopes this count
  if (n !== ids.length) throw badRequest('One or more referenced users do not exist in your organization');
}

export const projectsRouter = () =>
  crudRouter({
    Model: Project, name: 'project', perm: 'projects', createSchema, updateSchema,
    populate: [{ path: 'owner', select: 'name email' }, { path: 'members', select: 'name email' }],
    list: {
      searchFields: ['name', 'description', 'tags'],
      filters: [
        { param: 'status', type: 'enum', values: ['planning', 'active', 'on_hold', 'completed'] },
        { param: 'owner', type: 'id' }, { param: 'tag', field: 'tags', type: 'string' },
        { param: 'minBudget', field: 'budget', type: 'number', op: 'gte' }, { param: 'maxBudget', field: 'budget', type: 'number', op: 'lte' },
      ],
      sortable: ['name', 'status', 'budget', 'startDate', 'endDate', 'createdAt'], defaultSort: ['createdAt', 'desc'],
    },
    hooks: {
      beforeSave: async (_req, data) => { await checkRefs(data); return data; },
      afterCreate: (req, p) => notifyUsers(req.auth.orgId, (p.members || []).filter((m) => String(m) !== req.auth.userId), { type: 'project', title: 'Added to a project', message: `You were added to "${p.name}"`, data: { projectId: p._id } }).catch(() => {}),
      afterUpdate: (req, p, data) => data.members && notifyUsers(req.auth.orgId, p.members.filter((m) => String(m) !== req.auth.userId), { type: 'project', title: 'Project updated', message: `"${p.name}" was updated`, data: { projectId: p._id } }).catch(() => {}),
    },
  });
