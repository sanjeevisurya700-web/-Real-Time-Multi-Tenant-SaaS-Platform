/**
 * THE CRITICAL CHALLENGE
 * ----------------------
 * "A user belongs to Organization A but manually changes the organization ID in an API request
 *  to access Organization B's employee records."
 *
 * Every test below acts as that attacker: a legitimate, authenticated Organization-A user who
 * talks to the API directly (curl/Postman/devtools) and therefore bypasses whatever the React
 * frontend would have allowed. Run with:  npm test
 */
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { io as ioc } from 'socket.io-client';
import { boot, registerOrg, as, mkEmployee, addUser } from './helpers.js';

let ctx, A, B, a, b, aStaff, bEmployee, bProject, bFinance;

before(async () => {
  ctx = await boot();
  ctx.config.crossTenantStrikeLimit = 100000; // keep the main attacker session alive; the auto-revoke test lowers it
  A = await registerOrg(ctx, 'Acme'); // attacker's organization
  B = await registerOrg(ctx, 'Globex'); // victim organization
  a = as(ctx, A.token);
  b = as(ctx, B.token);
  aStaff = await addUser(ctx, A, 'Manager', 'mgr@acme.test');
  // victim data
  bEmployee = (await b('post', `/api/orgs/${B.orgId}/employees`, mkEmployee({ name: 'Victor Victim', salary: 150000 }))).body;
  bProject = (await b('post', `/api/orgs/${B.orgId}/projects`, { name: 'Secret Globex Project' })).body;
  bFinance = (await b('post', `/api/orgs/${B.orgId}/finance`, { type: 'expense', category: 'Acquisition', amount: 5e6 })).body;
  await a('post', `/api/orgs/${A.orgId}/employees`, mkEmployee({ name: 'Alice Employee' }));
});
after(() => ctx.stop());

describe('Attack 1 - swap the organization id in the URL', () => {
  for (const res of ['employees', 'projects', 'finance', 'documents', 'users', 'roles', 'audit-logs', 'notifications', 'dashboard']) {
    test(`GET /api/orgs/<ORG B>/${res} -> 403 TENANT_MISMATCH`, async () => {
      const r = await a('get', `/api/orgs/${B.orgId}/${res}`);
      assert.equal(r.status, 403);
      assert.equal(r.body.error, 'TENANT_MISMATCH');
      assert.ok(!JSON.stringify(r.body).includes('Victor'), 'no victim data in response');
    });
  }

  test('write attempts against ORG B (POST / PATCH / DELETE) are blocked and change nothing', async () => {
    const post = await a('post', `/api/orgs/${B.orgId}/employees`, mkEmployee({ name: 'Planted Backdoor' }));
    const patch = await a('patch', `/api/orgs/${B.orgId}/employees/${bEmployee._id}`, { name: 'Hacked' });
    const del = await a('delete', `/api/orgs/${B.orgId}/employees/${bEmployee._id}`);
    assert.deepEqual([post.status, patch.status, del.status], [403, 403, 403]);
    const list = await b('get', `/api/orgs/${B.orgId}/employees?limit=100`);
    assert.equal(list.body.data.length, 1);
    assert.equal(list.body.data[0].name, 'Victor Victim');
  });
});

describe('Attack 2 - keep own org in the URL but smuggle the victim org elsewhere', () => {
  const own = () => `/api/orgs/${A.orgId}/employees`;
  test('query string ?org=<B>', async () => assert.equal((await a('get', `${own()}?org=${B.orgId}`)).status, 403));
  test('query string ?orgId=<B>', async () => assert.equal((await a('get', `${own()}?orgId=${B.orgId}`)).status, 403));
  test('query string ?tenantId=<B>', async () => assert.equal((await a('get', `${own()}?tenantId=${B.orgId}`)).status, 403));
  test('operator injection ?org[$ne]=null', async () => assert.equal((await a('get', `${own()}?org[$ne]=null`)).status, 403));
  test('header X-Org-Id: <B>', async () => {
    const r = await ctx.req().get(own()).set('Authorization', `Bearer ${A.token}`).set('X-Org-Id', B.orgId);
    assert.equal(r.status, 403);
  });
  test('header X-Tenant-Id: <B>', async () => {
    const r = await ctx.req().get(own()).set('Authorization', `Bearer ${A.token}`).set('X-Tenant-Id', B.orgId);
    assert.equal(r.status, 403);
  });
  test('JSON body {"org": "<B>"} on create (mass-assignment)', async () => {
    const r = await a('post', own(), { ...mkEmployee(), org: B.orgId });
    assert.equal(r.status, 403);
  });
  test('nested body {"meta":{"organizationId":"<B>"}}', async () => {
    const r = await a('post', own(), { ...mkEmployee(), meta: { organizationId: B.orgId } });
    assert.equal(r.status, 403);
  });
  test('body {"org": {"$ne": null}} operator injection', async () => {
    const r = await a('post', own(), { ...mkEmployee(), org: { $ne: null } });
    assert.equal(r.status, 403);
  });
  test('body {"org": "<A>"} (own org) is allowed through the guard but still rejected by the strict schema', async () => {
    const r = await a('post', own(), { ...mkEmployee(), org: A.orgId });
    assert.equal(r.status, 400);
  });
});

describe('Attack 3 - IDOR: use own org path but victim record ids', () => {
  const own = () => `/api/orgs/${A.orgId}`;
  test('GET victim employee by id -> 404 (does not even confirm existence)', async () => {
    const r = await a('get', `${own()}/employees/${bEmployee._id}`);
    assert.equal(r.status, 404);
  });
  test('PATCH / DELETE victim employee by id -> 404 and victim record untouched', async () => {
    assert.equal((await a('patch', `${own()}/employees/${bEmployee._id}`, { name: 'Pwned' })).status, 404);
    assert.equal((await a('delete', `${own()}/employees/${bEmployee._id}`)).status, 404);
    const still = await b('get', `/api/orgs/${B.orgId}/employees/${bEmployee._id}`);
    assert.equal(still.body.name, 'Victor Victim');
  });
  test('victim project / finance ids are invisible', async () => {
    assert.equal((await a('get', `${own()}/projects/${bProject._id}`)).status, 404);
    assert.equal((await a('get', `${own()}/finance/${bFinance._id}`)).status, 404);
    assert.equal((await a('post', `${own()}/finance/${bFinance._id}/approve`)).status, 404);
  });
  test('victim data never shows up in own list/search, even with matching search terms', async () => {
    const r = await a('get', `${own()}/employees?q=Victor`);
    assert.equal(r.body.meta.total, 0);
    const all = await a('get', `${own()}/employees?limit=100`);
    assert.ok(all.body.data.every((e) => e.name !== 'Victor Victim'));
  });
  test('filter-operator injection (?department[$ne]=x) -> 400', async () => {
    assert.equal((await a('get', `${own()}/employees?department[$ne]=zzz`)).status, 400);
  });
  test('cross-reference: own finance record pointing at victim project id -> 400', async () => {
    const r = await a('post', `${own()}/finance`, { type: 'expense', category: 'x', amount: 1, project: bProject._id });
    assert.equal(r.status, 400);
  });
  test('cross-reference: own project with a victim user as member -> 400', async () => {
    const victimUser = B.userId;
    const r = await a('post', `${own()}/projects`, { name: 'p', members: [victimUser] });
    assert.equal(r.status, 400);
  });
  test('cannot assign a victim-org role to an own-org user', async () => {
    const vroles = (await b('get', `/api/orgs/${B.orgId}/roles`)).body.data;
    const r = await a('post', `${own()}/users`, { name: 'x', email: 'x@acme.test', password: 'Str0ngPassword!1', roleId: vroles.find((x) => x.name === 'Admin')._id });
    assert.equal(r.status, 400);
  });
});

describe('Attack 4 - forged / tampered tokens', () => {
  const claims = (o = {}) => ({ org: B.orgId, sid: aStaff.id, ...o });
  const opts = { subject: A.userId, issuer: 'tenantly-api', audience: 'tenantly-clients', expiresIn: '5m' };
  const hit = (tok) => ctx.req().get(`/api/orgs/${B.orgId}/employees`).set('Authorization', `Bearer ${tok}`);

  test('token re-signed with a guessed secret claiming ORG B -> 401', async () => {
    assert.equal((await hit(jwt.sign(claims(), 'guessed-secret', opts))).status, 401);
  });
  test('"alg: none" token -> 401', async () => {
    const h = Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url');
    const p = Buffer.from(JSON.stringify({ ...claims(), sub: A.userId, iss: 'tenantly-api', aud: 'tenantly-clients' })).toString('base64url');
    assert.equal((await hit(`${h}.${p}.`)).status, 401);
  });
  test('genuine token with the payload edited (org -> B) but old signature -> 401', async () => {
    const [h, , s] = A.token.split('.');
    const p = JSON.parse(Buffer.from(A.token.split('.')[1], 'base64url').toString());
    p.org = B.orgId;
    assert.equal((await hit(`${h}.${Buffer.from(JSON.stringify(p)).toString('base64url')}.${s}`)).status, 401);
  });
  test('even a CORRECTLY SIGNED token (simulating a leaked secret) naming org B for an org-A user -> 401 (DB re-verification)', async () => {
    const sid = (await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Session.findOne({ user: A.userId })))._id;
    const t = ctx.tokens.signAccess({ userId: A.userId, orgId: B.orgId, sid });
    assert.equal((await hit(t)).status, 401);
  });
  test('missing / garbage Authorization header -> 401', async () => {
    assert.equal((await ctx.req().get(`/api/orgs/${A.orgId}/employees`)).status, 401);
    assert.equal((await ctx.req().get(`/api/orgs/${A.orgId}/employees`).set('Authorization', 'Bearer abc')).status, 401);
  });
});

describe('Layer 3 - the data layer enforces tenancy even if a route handler is buggy', () => {
  test('a query that explicitly asks for another org\'s rows has its org filter OVERRIDDEN -> only own-org rows come back', async () => {
    const rows = await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.find({ org: B.orgId }));
    assert.ok(rows.every((r) => String(r.org) === A.orgId));
    assert.ok(!rows.some((r) => r.name === 'Victor Victim'));
  });
  test('$or / $where style filters cannot widen the scope', async () => {
    const rows = await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.find({ $or: [{ org: B.orgId }, { name: 'Victor Victim' }] }));
    assert.equal(rows.length, 0);
  });
  test('aggregation pipelines are scoped too', async () => {
    const [row] = await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.aggregate([{ $group: { _id: null, n: { $sum: 1 } } }]));
    assert.equal(row.n, 1); // only Alice Employee
  });
  test('queries without a tenant context are REFUSED (fail closed)', async () => {
    await assert.rejects(() => ctx.models.Employee.find({}), /TenantContextMissing/);
    await assert.rejects(() => ctx.models.Employee.create({ name: 'x', email: 'x@x.t', department: 'd', position: 'p' }), /TenantContextMissing/);
  });
  test('cannot write a document into another tenant', async () => {
    await assert.rejects(
      () => ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.create({ org: B.orgId, name: 'x', email: 'evil@x.t', department: 'd', position: 'p' })),
      /TenantMismatch/
    );
  });
  test('updates cannot re-parent a record to another org', async () => {
    const e = await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.findOne({}));
    await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.updateOne({ _id: e._id }, { $set: { org: B.orgId } }));
    const again = await ctx.tenant.runWithTenant(A.orgId, () => ctx.models.Employee.findById(e._id));
    assert.equal(String(again.org), A.orgId);
  });
});

describe('Detection & response', () => {
  test('attempts are written to the ATTACKER\'s audit log (status=denied) with what was tried', async () => {
    const r = await a('get', `/api/orgs/${A.orgId}/audit-logs?action=SECURITY_CROSS_TENANT_ATTEMPT&limit=100`);
    assert.equal(r.status, 200);
    assert.ok(r.body.meta.total >= 10);
    const e = r.body.data[0];
    assert.equal(e.status, 'denied');
    assert.equal(e.actorEmail, A.email);
    assert.ok(e.meta.attempted.length >= 1);
  });
  test('the victim organization\'s audit log is not polluted and exposes nothing about the attacker', async () => {
    const r = await b('get', `/api/orgs/${B.orgId}/audit-logs?limit=100`);
    assert.ok(r.body.data.every((x) => x.action !== 'SECURITY_CROSS_TENANT_ATTEMPT'));
    assert.ok(!JSON.stringify(r.body).includes(A.email));
  });
  test('org admins are notified in real time over Socket.IO (security:alert) while a different org hears nothing', async () => {
    const connect = (token) => new Promise((res, rej) => { const s = ioc(ctx.url, { auth: { token }, transports: ['websocket'] }); s.on('ready', () => res(s)); s.on('connect_error', rej); });
    const adminSock = await connect(A.token);
    const victimSock = await connect(B.token);
    const got = [];
    adminSock.on('security:alert', (p) => got.push(['A', p]));
    victimSock.on('security:alert', (p) => got.push(['B', p]));
    const notif = new Promise((res) => adminSock.on('notification', (n) => n.type === 'security' && res(n)));
    await as(ctx, aStaff.token)('get', `/api/orgs/${B.orgId}/employees`); // manager of org A pokes org B
    const n = await Promise.race([notif, new Promise((_, rej) => setTimeout(() => rej(new Error('no notification')), 4000))]);
    assert.match(n.title, /Cross-tenant/);
    await new Promise((r) => setTimeout(r, 200));
    assert.ok(got.some(([who]) => who === 'A'));
    assert.ok(!got.some(([who]) => who === 'B'));
    adminSock.close(); victimSock.close();
  });
  test('repeated attempts auto-revoke the attacker\'s session: the stolen/abused token dies', async () => {
    const t = await addUser(ctx, A, 'Employee', 'persistent@acme.test');
    const me = as(ctx, t.token);
    const codes = [];
    const saved = ctx.config.crossTenantStrikeLimit;
    ctx.config.crossTenantStrikeLimit = 5;
    try {
      for (let i = 0; i < 5; i++) codes.push((await me('get', `/api/orgs/${B.orgId}/employees`)).status);
    } finally { ctx.config.crossTenantStrikeLimit = saved; }
    assert.ok(codes.every((c) => c === 403));
    const after = await me('get', `/api/orgs/${A.orgId}/employees`); // perfectly legitimate request, but the session is gone
    assert.equal(after.status, 401);
  });
});

describe('Legitimate access keeps working', () => {
  test('own org path returns own data only', async () => {
    const r = await a('get', `/api/orgs/${A.orgId}/employees`);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.data.map((e) => e.name), ['Alice Employee']);
  });
  test('victim org sees own data; salary visible to admin', async () => {
    const r = await b('get', `/api/orgs/${B.orgId}/employees/${bEmployee._id}`);
    assert.equal(r.status, 200);
    assert.equal(r.body.salary, 150000);
  });
});
