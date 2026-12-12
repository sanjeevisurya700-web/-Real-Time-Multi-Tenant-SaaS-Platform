import { Router } from 'express';
import { Employee, Organization } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';
import { authenticate } from '../middleware/auth.js';
import { wrap } from '../utils/async.js';

/**
 * DEMO ONLY (DEMO_MODE=true, disabled in production by config).
 * Gives the "Security Lab" page the ids of ANOTHER organization so a logged-in user can try to
 * attack it. A real attacker would have to guess / harvest these ids - which is exactly why the
 * backend must not rely on them being secret.
 */
export function demoRouter() {
  const r = Router();
  r.get('/victim', authenticate, wrap(async (req, res) => {
    const other = await Organization.findOne({ _id: { $ne: req.auth.orgId } }).sort({ createdAt: 1 });
    if (!other) return res.json({ victim: null });
    const emp = await runWithTenant(other._id, () => Employee.findOne({}).select('_id name'));
    res.json({ victim: { orgId: other._id, orgName: other.name, employeeId: emp?._id, employeeName: emp?.name } });
  }));
  return r;
}
