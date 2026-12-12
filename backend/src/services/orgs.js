import { Organization, Role, User } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';
import { DEFAULT_ROLES } from '../permissions.js';
import bcrypt from 'bcryptjs';
import { conflict } from '../utils/errors.js';

export const hashPassword = (pw) => bcrypt.hash(pw, 12);
const slugify = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'org';

/** Create a tenant with its default roles and first admin. */
export async function createOrganization({ orgName, name, email, password }) {
  let slug = slugify(orgName);
  if (await Organization.exists({ slug })) throw conflict('An organization with a similar name already exists');
  const org = await Organization.create({ name: orgName, slug });
  const passwordHash = await hashPassword(password);
  const user = await runWithTenant(org._id, async () => {
    const roles = {};
    for (const [rn, perms] of Object.entries(DEFAULT_ROLES)) {
      roles[rn] = await Role.create({ name: rn, permissions: perms, isSystem: true, description: `Default ${rn} role` });
    }
    return User.create({ name, email, passwordHash, role: roles.Admin._id });
  });
  return { org, user };
}
