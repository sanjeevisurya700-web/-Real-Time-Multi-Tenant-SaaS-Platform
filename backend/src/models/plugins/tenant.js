import { AsyncLocalStorage } from 'node:async_hooks';
import { Schema, Types } from 'mongoose';

/**
 * TENANT ISOLATION AT THE DATA LAYER
 * ----------------------------------
 * The tenant id lives in an AsyncLocalStorage store that is populated ONLY from the verified
 * access-token (see utils/async.js -> h()). This plugin then:
 *   - forces `org = <current tenant>` onto EVERY find/update/delete/count/aggregate (overriding any
 *     `org` an attacker managed to smuggle into a filter),
 *   - stamps `org` on every document that is saved, refusing a mismatching one,
 *   - makes `org` immutable,
 *   - REFUSES to run when no tenant context exists (fail closed - a forgotten filter can't leak data).
 * So even a buggy route handler that forgets to filter by org cannot read another tenant's rows.
 */
const store = new AsyncLocalStorage();
export const runWithTenant = (orgId, fn) => store.run({ orgId: String(orgId) }, fn);
export const currentTenant = () => store.getStore()?.orgId;

const QUERY_OPS = [
  'find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace',
  'countDocuments', 'updateOne', 'updateMany', 'replaceOne', 'deleteOne', 'deleteMany', 'distinct',
];

export function tenantPlugin(schema) {
  schema.add({
    org: { type: Schema.Types.ObjectId, ref: 'Organization', required: true, immutable: true, index: true },
  });

  schema.pre(QUERY_OPS, function (next) {
    const t = currentTenant();
    if (!t) return next(new Error(`TenantContextMissing: refusing unscoped query on ${this.model.modelName}`));
    this.setQuery({ ...this.getQuery(), org: new Types.ObjectId(t) });
    const u = this.getUpdate?.();
    if (u) {
      delete u.org;
      if (u.$set) delete u.$set.org;
      if (u.$setOnInsert) delete u.$setOnInsert.org;
    }
    next();
  });

  schema.pre('aggregate', function (next) {
    const t = currentTenant();
    if (!t) return next(new Error('TenantContextMissing: refusing unscoped aggregate'));
    this.pipeline().unshift({ $match: { org: new Types.ObjectId(t) } });
    next();
  });

  schema.pre('validate', function (next) {
    const t = currentTenant();
    if (!t) return next(new Error('TenantContextMissing: refusing unscoped write'));
    if (this.org && String(this.org) !== t) return next(new Error('TenantMismatch: document belongs to another tenant'));
    this.org = t;
    next();
  });
}
