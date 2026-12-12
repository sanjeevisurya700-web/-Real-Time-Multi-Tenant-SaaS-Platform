import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { io as ioc } from 'socket.io-client';
import { boot, registerOrg, as, addUser, rolesOf, mkEmployee } from './helpers.js';

let ctx, A, B, admin, mgr, staff, fin, roles;
before(async () => {
  ctx = await boot();
  A = await registerOrg(ctx, 'Acme'); B = await registerOrg(ctx, 'Globex');
  admin = as(ctx, A.token);
  mgr = await addUser(ctx, A, 'Manager', 'mgr@acme.test');
  staff = await addUser(ctx, A, 'Employee', 'staff@acme.test');
  fin = await addUser(ctx, A, 'Finance', 'fin@acme.test');
  roles = await rolesOf(ctx, A);
});
after(() => ctx.stop());
const base = () => `/api/orgs/${A.orgId}`;

describe('Organization-specific roles & permissions', () => {
  test('Employee role is read-only; Manager can write; permission checks happen server-side', async () => {
    const s = as(ctx, staff.token), m = as(ctx, mgr.token);
    assert.equal((await s('get', `${base()}/employees`)).status, 200);
    const denied = await s('post', `${base()}/employees`, mkEmployee());
    assert.equal(denied.status, 403); assert.equal(denied.body.error, 'MISSING_PERMISSION');
    assert.equal((await m('post', `${base()}/employees`, mkEmployee())).status, 201);
    assert.equal((await s('get', `${base()}/finance`)).status, 403);
    assert.equal((await s('get', `${base()}/audit-logs`)).status, 403);
  });

  test('field-level security: salary hidden without employees:salary, and cannot be written', async () => {
    const e = (await admin('post', `${base()}/employees`, mkEmployee({ salary: 123456 }))).body;
    const asStaff = await as(ctx, staff.token)('get', `${base()}/employees/${e._id}`);
    assert.equal(asStaff.body.salary, undefined);
    const asMgr = await as(ctx, mgr.token)('patch', `${base()}/employees/${e._id}`, { salary: 1 });
    assert.equal(asMgr.status, 403);
    assert.equal((await admin('get', `${base()}/employees/${e._id}`)).body.salary, 123456);
  });

  test('custom roles can be created per organization; the same role name may exist in another org', async () => {
    const r = await admin('post', `${base()}/roles`, { name: 'Auditor', permissions: ['audit:read', 'employees:read'] });
    assert.equal(r.status, 201);
    const other = await as(ctx, B.token)('post', `/api/orgs/${B.orgId}/roles`, { name: 'Auditor', permissions: ['finance:read'] });
    assert.equal(other.status, 201);
    const u = await addUser(ctx, A, 'Auditor', 'auditor@acme.test');
    assert.equal((await as(ctx, u.token)('get', `${base()}/audit-logs`)).status, 200);
    assert.equal((await as(ctx, u.token)('get', `${base()}/finance`)).status, 403);
  });

  test('permission changes apply immediately (no waiting for token expiry)', async () => {
    const r = (await admin('post', `${base()}/roles`, { name: 'Temp', permissions: ['projects:read'] })).body;
    const t = await addUser(ctx, A, 'Temp', 'temp@acme.test');
    assert.equal((await as(ctx, t.token)('get', `${base()}/projects`)).status, 200);
    await admin('patch', `${base()}/roles/${r._id}`, { permissions: [] });
    assert.equal((await as(ctx, t.token)('get', `${base()}/projects`)).status, 403);
  });

  test('privilege escalation is blocked: a manager cannot create admins or grant permissions they lack', async () => {
    const m = as(ctx, mgr.token);
    const mk = await m('post', `${base()}/users`, { name: 'E', email: 'e@acme.test', password: 'Str0ngPassword!1', roleId: roles.Admin._id });
    assert.equal(mk.status, 403);
    const role = await m('post', `${base()}/roles`, { name: 'Sneaky', permissions: ['roles:manage'] });
    assert.equal(role.status, 403); // manager lacks roles:manage anyway
    const adminUser = (await admin('get', `${base()}/users?q=admin@`)).body.data[0];
    assert.equal((await m('patch', `${base()}/users/${adminUser.id}`, { status: 'suspended' })).status, 403);
  });

  test('you cannot change your own role/status, and the last admin cannot be removed', async () => {
    assert.equal((await admin('patch', `${base()}/users/${A.userId}`, { status: 'suspended' })).status, 403);
    assert.equal((await admin('delete', `${base()}/users/${A.userId}`)).status, 403);
  });

  test('mass assignment of privileged fields is rejected (strict schemas)', async () => {
    const r = await admin('post', `${base()}/employees`, { ...mkEmployee(), createdBy: A.userId, _id: 'x', isAdmin: true });
    assert.equal(r.status, 400);
    const reg = await ctx.req().post('/api/auth/register').send({ orgName: 'Mass', name: 'M', email: 'm@m.test', password: 'Str0ngPassword!1', role: 'Admin' });
    assert.equal(reg.status, 400);
  });
});

describe('Search, filtering, sorting and pagination', () => {
  before(async () => {
    const depts = ['Engineering', 'Sales', 'HR'];
    for (let i = 0; i < 25; i++) {
      await admin('post', `${base()}/employees`, mkEmployee({ name: `Bulk Person ${String(i).padStart(2, '0')}`, department: depts[i % 3], salary: 1000 * (i + 1), skills: i % 2 ? ['go'] : ['node'], status: i % 5 === 0 ? 'on_leave' : 'active' }));
    }
  });
  const list = (qs) => admin('get', `${base()}/employees?${qs}`);

  test('pagination returns meta and honours page/limit', async () => {
    const p1 = await list('q=Bulk&limit=10&page=1&sort=name&order=asc');
    assert.equal(p1.body.data.length, 10);
    assert.equal(p1.body.meta.total, 25); assert.equal(p1.body.meta.totalPages, 3); assert.equal(p1.body.meta.hasNext, true);
    const p3 = await list('q=Bulk&limit=10&page=3&sort=name&order=asc');
    assert.equal(p3.body.data.length, 5); assert.equal(p3.body.meta.hasNext, false);
    assert.equal(p1.body.data[0].name, 'Bulk Person 00');
  });
  test('limit is capped at 100', async () => assert.equal((await list('limit=100000')).body.meta.limit, 100));
  test('full-text-ish search over several fields is case-insensitive', async () => assert.equal((await list('q=bulk%20person%2007')).body.meta.total, 1));
  test('filters combine (department + status + salary range + skill)', async () => {
    const r = await list('q=Bulk&department=Engineering&status=active&minSalary=5000&maxSalary=20000&skill=node');
    assert.ok(r.body.data.length > 0);
    assert.ok(r.body.data.every((e) => e.department === 'Engineering' && e.status === 'active' && e.salary >= 5000 && e.salary <= 20000 && e.skills.includes('node')));
  });
  test('sorting is whitelisted', async () => {
    const r = await list('q=Bulk&sort=salary&order=desc&limit=3');
    assert.deepEqual(r.body.data.map((e) => e.salary), [25000, 24000, 23000]);
    assert.equal((await list('sort=passwordHash')).status, 400);
  });
  test('regex metacharacters in search are escaped (no ReDoS / regex injection)', async () => {
    const r = await list('q=' + encodeURIComponent('(a+)+$.*'));
    assert.equal(r.status, 200); assert.equal(r.body.meta.total, 0);
  });
  test('bad filter values -> 400', async () => {
    assert.equal((await list('status=hacked')).status, 400);
    assert.equal((await list('minSalary=abc')).status, 400);
    assert.equal((await list('q=a&q=b')).status, 200); // hpp collapses duplicates to the last value (no array reaches the query builder)
  });
});

describe('Audit logs for sensitive activity', () => {
  test('creates, updates, deletes, role changes and logins are recorded with actor + IP', async () => {
    const e = (await admin('post', `${base()}/employees`, mkEmployee())).body;
    await admin('patch', `${base()}/employees/${e._id}`, { position: 'Lead' });
    await admin('delete', `${base()}/employees/${e._id}`);
    const log = (await admin('get', `${base()}/audit-logs?resourceId=${e._id}&limit=50`)).body;
    const q = await admin('get', `${base()}/audit-logs?q=${e._id}&limit=50`);
    assert.deepEqual(q.body.data.map((x) => x.action).sort(), ['EMPLOYEE_CREATED', 'EMPLOYEE_DELETED', 'EMPLOYEE_UPDATED']);
    assert.ok(q.body.data.every((x) => x.actorEmail === A.email && x.ip));
    assert.ok(log);
    const logins = await admin('get', `${base()}/audit-logs?action=LOGIN_SUCCESS`);
    assert.ok(logins.body.meta.total >= 3);
  });
  test('denied permission attempts are logged', async () => {
    await as(ctx, staff.token)('post', `${base()}/employees`, mkEmployee());
    const r = await admin('get', `${base()}/audit-logs?action=PERMISSION_DENIED&status=denied`);
    assert.ok(r.body.meta.total >= 1);
  });
  test('audit logs are immutable at the ODM layer', async () => {
    await assert.rejects(() => ctx.tenant.runWithTenant(A.orgId, () => ctx.models.AuditLog.deleteMany({})), /append-only/);
    await assert.rejects(() => ctx.tenant.runWithTenant(A.orgId, () => ctx.models.AuditLog.updateOne({}, { action: 'x' })), /append-only/);
  });
  test('audit log filter by date range / actor works and is paginated', async () => {
    const r = await admin('get', `${base()}/audit-logs?from=2000-01-01&to=2100-01-01&limit=5&page=2`);
    assert.equal(r.status, 200); assert.equal(r.body.meta.page, 2);
  });
});

describe('Finance workflow & real-time events', () => {
  test('separation of duties + approval notifies the creator over Socket.IO', async () => {
    const f = as(ctx, fin.token);
    const rec = (await f('post', `${base()}/finance`, { type: 'expense', category: 'Travel', amount: 500 })).body;
    assert.equal((await f('post', `${base()}/finance/${rec._id}/approve`)).status, 403); // own record
    const sock = ioc(ctx.url, { auth: { token: fin.token }, transports: ['websocket'] });
    await new Promise((res, rej) => { sock.on('ready', res); sock.on('connect_error', rej); });
    const got = new Promise((res) => sock.on('notification', res));
    assert.equal((await admin('post', `${base()}/finance/${rec._id}/approve`)).status, 200);
    const n = await Promise.race([got, new Promise((_, rej) => setTimeout(() => rej(new Error('no push')), 4000))]);
    assert.match(n.title, /approved/);
    assert.equal((await f('patch', `${base()}/finance/${rec._id}`, { amount: 1 })).status, 400); // immutable once decided
    assert.equal((await admin('get', `${base()}/finance/summary`)).body.expense, 500);
    sock.close();
  });

  test('org-wide data events reach only members of that org', async () => {
    const mk = (t) => new Promise((res, rej) => { const s = ioc(ctx.url, { auth: { token: t }, transports: ['websocket'] }); s.on('ready', () => res(s)); s.on('connect_error', rej); });
    const sa = await mk(staff.token), sb = await mk(B.token);
    const seen = { a: [], b: [] };
    sa.on('employee:created', (p) => seen.a.push(p)); sb.on('employee:created', (p) => seen.b.push(p));
    await admin('post', `${base()}/employees`, mkEmployee());
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(seen.a.length, 1); assert.equal(seen.b.length, 0);
    sa.close(); sb.close();
  });
});

describe('Secure file uploads', () => {
  const PDF = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.from('TOP-SECRET-PLAINTEXT-MARKER merger plans')]);
  const upload = (token, buf, name, fields = {}, orgId = A.orgId) => {
    let r = ctx.req().post(`/api/orgs/${orgId}/documents`).set('Authorization', `Bearer ${token}`);
    for (const [k, v] of Object.entries(fields)) r = r.field(k, v);
    return r.attach('file', buf, name);
  };
  let doc;

  test('upload a valid PDF; stored name is random, content is encrypted at rest', async () => {
    const r = await upload(admin && A.token, PDF, 'plan.pdf', { visibility: 'org' });
    assert.equal(r.status, 201);
    doc = r.body;
    assert.equal(doc.storedName, undefined);
    const dir = path.join(ctx.uploadDir, A.orgId);
    const files = fs.readdirSync(dir);
    assert.equal(files.length, 1);
    assert.match(files[0], /^[a-f0-9]{32}$/);
    assert.ok(!fs.readFileSync(path.join(dir, files[0])).includes('TOP-SECRET-PLAINTEXT-MARKER'), 'ciphertext only');
  });
  test('authorized download returns the exact bytes with safe headers', async () => {
    const r = await ctx.req().get(`${base()}/documents/${doc._id}/download`).set('Authorization', `Bearer ${staff.token}`).buffer().parse((res, cb) => { const c = []; res.on('data', (d) => c.push(d)); res.on('end', () => cb(null, Buffer.concat(c))); });
    assert.equal(r.status, 200);
    assert.ok(Buffer.compare(r.body, PDF) === 0);
    assert.match(r.headers['content-disposition'], /^attachment/);
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
  });
  test('disallowed extension (.exe / .html / .svg) -> 415', async () => {
    for (const n of ['evil.exe', 'x.html', 'x.svg', 'noext']) assert.equal((await upload(A.token, Buffer.from('MZ....'), n)).status, 415, n);
  });
  test('content/extension mismatch (an .exe renamed to .pdf) -> 415 and audited', async () => {
    const r = await upload(A.token, Buffer.from('MZ\x90\x00evil'), 'invoice.pdf');
    assert.equal(r.status, 415);
    const log = await admin('get', `${base()}/audit-logs?action=DOCUMENT_UPLOAD_REJECTED`);
    assert.ok(log.body.meta.total >= 1);
  });
  test('path traversal in the file name cannot escape the upload dir', async () => {
    const r = await upload(A.token, PDF, '../../../../etc/passwd.pdf');
    assert.equal(r.status, 201);
    assert.ok(!r.body.originalName.includes('/'));
    const dir = path.join(ctx.uploadDir, A.orgId);
    assert.ok(fs.readdirSync(dir).every((f) => /^[a-f0-9]{32}$/.test(f)));
  });
  test('oversized files -> 413', async () => {
    const big = Buffer.concat([Buffer.from('%PDF'), Buffer.alloc(ctx.config.maxUploadBytes + 10, 1)]);
    assert.equal((await upload(A.token, big, 'big.pdf')).status, 413);
  });
  test('uploads require the documents:write permission', async () => {
    assert.equal((await upload(staff.token, PDF, 'x.pdf')).status, 403);
  });
  test('document ACLs: restricted docs are visible only to the allowed roles; private only to owner/admin', async () => {
    const restricted = (await upload(A.token, PDF, 'fin-only.pdf', { visibility: 'restricted', allowedRoles: roles.Finance._id })).body;
    const priv = (await upload(mgr.token, PDF, 'mgr-private.pdf', { visibility: 'private' })).body;
    const dl = (tok, id) => as(ctx, tok)('get', `${base()}/documents/${id}/download`);
    assert.equal((await dl(fin.token, restricted._id)).status, 200);
    assert.equal((await dl(staff.token, restricted._id)).status, 403);
    assert.equal((await dl(staff.token, priv._id)).status, 403);
    assert.equal((await dl(mgr.token, priv._id)).status, 200);
    assert.equal((await dl(A.token, priv._id)).status, 200); // admin
    const staffList = (await as(ctx, staff.token)('get', `${base()}/documents?limit=100`)).body.data;
    assert.ok(!staffList.some((d) => [restricted._id, priv._id].includes(d._id)));
    const denied = await admin('get', `${base()}/audit-logs?action=DOCUMENT_ACCESS_DENIED`);
    assert.ok(denied.body.meta.total >= 2);
  });
  test('CROSS-TENANT: another org cannot download, list, delete or even detect the document', async () => {
    const b = as(ctx, B.token);
    assert.equal((await b('get', `${base()}/documents/${doc._id}/download`)).status, 403);            // foreign org in URL
    assert.equal((await b('get', `/api/orgs/${B.orgId}/documents/${doc._id}/download`)).status, 404); // own org, foreign id
    assert.equal((await b('delete', `/api/orgs/${B.orgId}/documents/${doc._id}`)).status, 404);
    assert.equal((await b('get', `/api/orgs/${B.orgId}/documents`)).body.meta.total, 0);
    assert.equal((await upload(B.token, PDF, 'x.pdf', { org: A.orgId }, B.orgId)).status, 403);        // multipart org smuggling
    assert.equal((await upload(B.token, PDF, 'x.pdf', {}, A.orgId)).status, 403);
  });
  test('files are encrypted with a per-tenant key: copying ciphertext between tenants does not decrypt', async () => {
    const srcDir = path.join(ctx.uploadDir, A.orgId);
    const stored = ctx.tenant.runWithTenant(A.orgId, () => ctx.models.DocumentFile.findById(doc._id));
    const d = await stored;
    const bDir = path.join(ctx.uploadDir, B.orgId); fs.mkdirSync(bDir, { recursive: true });
    fs.copyFileSync(path.join(srcDir, d.storedName), path.join(bDir, d.storedName));
    await ctx.tenant.runWithTenant(B.orgId, () => ctx.models.DocumentFile.collection.insertOne({ ...d.toObject(), _id: new (ctx.models.DocumentFile.base.Types.ObjectId)(), org: new (ctx.models.DocumentFile.base.Types.ObjectId)(B.orgId) }));
    const planted = await ctx.tenant.runWithTenant(B.orgId, () => ctx.models.DocumentFile.findOne({ title: d.title }));
    const r = await as(ctx, B.token)('get', `/api/orgs/${B.orgId}/documents/${planted._id}/download`);
    assert.equal(r.status, 404); // GCM auth-tag failure with tenant B's key
  });
  test('delete removes the encrypted blob from disk', async () => {
    const r = (await upload(A.token, PDF, 'tmp.pdf')).body;
    const before = fs.readdirSync(path.join(ctx.uploadDir, A.orgId)).length;
    assert.equal((await admin('delete', `${base()}/documents/${r._id}`)).status, 200);
    assert.equal(fs.readdirSync(path.join(ctx.uploadDir, A.orgId)).length, before - 1);
  });
});

describe('Input sanitisation', () => {
  test('HTML angle brackets are stripped from free-text fields', async () => {
    const r = await admin('post', `${base()}/employees`, mkEmployee({ name: '<script>alert(1)</script>Eve' }));
    assert.equal(r.status, 201);
    assert.ok(!/[<>]/.test(r.body.name));
  });
});
