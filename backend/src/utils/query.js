import { Types } from 'mongoose';
import { badRequest } from './errors.js';

export const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export const isObjectId = (v) => typeof v === 'string' && /^[a-f\d]{24}$/i.test(v);

/**
 * Declarative list-query parser: search (q), filters, sorting, pagination.
 * Every value must be a plain string - objects/arrays (NoSQL operator injection) are rejected.
 *
 * cfg = { searchFields: [], filters: [{param, field?, type, values?, op?}], sortable: [], defaultSort }
 */
export function parseListQuery(query, cfg) {
  const str = (k) => {
    const v = query[k];
    if (v === undefined || v === '') return undefined;
    if (typeof v !== 'string') throw badRequest(`Query parameter "${k}" must be a single string`);
    return v;
  };
  const page = Math.max(1, parseInt(str('page') || '1', 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(str('limit') || '20', 10) || 20));

  const and = [];
  const q = str('q');
  if (q && cfg.searchFields?.length) {
    const rx = new RegExp(escapeRegex(q.slice(0, 100)), 'i'); // escaped => no ReDoS / regex injection
    and.push({ $or: cfg.searchFields.map((f) => ({ [f]: rx })) });
  }
  for (const f of cfg.filters || []) {
    const raw = str(f.param);
    if (raw === undefined) continue;
    const field = f.field || f.param;
    let val = raw;
    if (f.type === 'enum') {
      if (!f.values.includes(raw)) throw badRequest(`Invalid value for "${f.param}"`);
    } else if (f.type === 'number') {
      val = Number(raw);
      if (!Number.isFinite(val)) throw badRequest(`"${f.param}" must be a number`);
    } else if (f.type === 'date') {
      val = new Date(raw);
      if (isNaN(val)) throw badRequest(`"${f.param}" must be a valid date`);
    } else if (f.type === 'id') {
      if (!isObjectId(raw)) throw badRequest(`"${f.param}" must be an id`);
      val = new Types.ObjectId(raw);
    } else if (f.type === 'bool') {
      val = raw === 'true';
    }
    and.push({ [field]: f.op && f.op !== 'eq' ? { [`$${f.op}`]: val } : val });
  }

  const sortKey = str('sort') || cfg.defaultSort?.[0] || 'createdAt';
  if (!(cfg.sortable || ['createdAt']).includes(sortKey)) throw badRequest(`Cannot sort by "${sortKey}"`);
  const dir = (str('order') || cfg.defaultSort?.[1] || 'desc') === 'asc' ? 1 : -1;

  return {
    filter: and.length ? { $and: and } : {},
    sort: { [sortKey]: dir, _id: 1 },
    page,
    limit,
    skip: (page - 1) * limit,
  };
}

export const pageMeta = (total, page, limit) => ({
  total,
  page,
  limit,
  totalPages: Math.max(1, Math.ceil(total / limit)),
  hasNext: page * limit < total,
});
