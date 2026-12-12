import { fileURLToPath } from 'node:url';
import { connectDb, disconnectDb } from './db.js';
import { Employee, Organization, Project, FinancialRecord, Role, User } from './models/index.js';
import { runWithTenant } from './models/plugins/tenant.js';
import { createOrganization, hashPassword } from './services/orgs.js';

export const DEMO_PASSWORD = 'Passw0rd!Demo1';

const DATA = {
  acme: { name: 'Acme Corp', admin: ['Alice Admin', 'alice@acme.test'], emps: [['Ann Archer', 'Engineering', 'Backend Dev'], ['Bob Baker', 'Engineering', 'SRE'], ['Cara Cole', 'Sales', 'Account Exec']] },
  globex: { name: 'Globex Inc', admin: ['Gina Global', 'gina@globex.test'], emps: [['Greg Gray', 'Finance', 'Controller'], ['Hana Hill', 'HR', 'Recruiter'], ['Ivan Ito', 'Engineering', 'Data Scientist']] },
};

/** Seeds two organizations with data, a manager and an employee user in each. Idempotent. */
export async function seedDemo(log = console.log) {
  for (const [slug, d] of Object.entries(DATA)) {
    if (await Organization.exists({ slug })) continue;
    const { org } = await createOrganization({ orgName: d.name, name: d.admin[0], email: d.admin[1], password: DEMO_PASSWORD });
    await runWithTenant(org._id, async () => {
      const roles = Object.fromEntries((await Role.find({})).map((r) => [r.name, r]));
      const ph = await hashPassword(DEMO_PASSWORD);
      const d2 = slug;
      await User.create({ name: `${d2} Manager`, email: `manager@${d2}.test`, passwordHash: ph, role: roles.Manager._id });
      await User.create({ name: `${d2} Finance`, email: `finance@${d2}.test`, passwordHash: ph, role: roles.Finance._id });
      await User.create({ name: `${d2} Staff`, email: `staff@${d2}.test`, passwordHash: ph, role: roles.Employee._id });
      for (const [name, department, position] of d.emps)
        await Employee.create({ name, email: `${name.split(' ')[0].toLowerCase()}@${slug}.test`, department, position, salary: 90000, skills: ['node', 'react'] });
      await Project.create({ name: `${d.name} Platform`, status: 'active', budget: 250000, tags: ['core'] });
      await FinancialRecord.create({ type: 'income', category: 'Subscriptions', amount: 120000, status: 'approved' });
      await FinancialRecord.create({ type: 'expense', category: 'Cloud', amount: 18000, status: 'approved' });
    });
    log(`[seed] ${d.name}: org=${org._id}  login: slug="${slug}" email=${d.admin[1]} password=${DEMO_PASSWORD}`);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await connectDb();
  await seedDemo();
  await disconnectDb();
}
