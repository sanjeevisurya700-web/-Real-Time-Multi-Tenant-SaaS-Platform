import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import request from 'supertest';
import { MongoMemoryServer } from 'mongodb-memory-server';

// Must be set BEFORE src/config.js is imported (it is imported dynamically in boot()).
process.env.NODE_ENV = 'test';
process.env.RATE_AUTH_MAX ??= '1000';
process.env.RATE_GLOBAL_MAX ??= '100000';
process.env.RATE_REGISTER_MAX ??= '1000';
process.env.RATE_UPLOAD_MAX ??= '1000';

export const PASSWORD = 'Str0ngPassword!1';

export async function boot(appOpts = {}) {
  process.env.UPLOAD_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tenantly-uploads-'));
  // TEST_MONGO_URI=<any reachable MongoDB / Atlas URI> runs the suite there (in a throw-away database)
  // instead of downloading + launching an in-memory mongod.
  let mongod = null, uri;
  if (process.env.TEST_MONGO_URI) {
    const u = new URL(process.env.TEST_MONGO_URI);
    u.pathname = '/tenantly_test_' + Math.random().toString(36).slice(2, 10);
    uri = u.toString();
  } else {
    mongod = await MongoMemoryServer.create();
    uri = mongod.getUri('test');
  }
  const { connectDb, disconnectDb } = await import('../src/db.js');
  await connectDb(uri);
  const { createApp } = await import('../src/app.js');
  const { attachSocket } = await import('../src/socket.js');
  const app = createApp(appOpts);
  const server = http.createServer(app);
  const io = attachSocket(server);
  await new Promise((r) => server.listen(0, r));
  const port = server.address().port;
  const models = await import('../src/models/index.js');
  const tenant = await import('../src/models/plugins/tenant.js');
  const tokens = await import('../src/services/tokens.js');
  const { config } = await import('../src/config.js');
  return {
    app, port, url: `http://127.0.0.1:${port}`, models, tenant, tokens, config, uploadDir: process.env.UPLOAD_DIR,
    req: () => request(app),
    async stop() { io.close(); await new Promise((r) => server.close(r)); if (!mongod) await (await import('mongoose')).default.connection.dropDatabase(); await disconnectDb(); await mongod?.stop(); fs.rmSync(process.env.UPLOAD_DIR, { recursive: true, force: true }); },
  };
}

export const cookieOf = (res) => (res.headers['set-cookie'] || []).map((c) => c.split(';')[0]).find((c) => c.startsWith('rt='));

/** Register a brand new organization; returns ids + tokens. */
export async function registerOrg(ctx, name, extra = {}) {
  const slug = name.toLowerCase();
  const res = await ctx.req().post('/api/auth/register').send({ orgName: name, name: `${name} Admin`, email: `admin@${slug}.test`, password: PASSWORD, ...extra });
  if (res.status !== 201) throw new Error(`register failed: ${res.status} ${JSON.stringify(res.body)}`);
  return { orgId: res.body.org.id, slug: res.body.org.slug, token: res.body.accessToken, cookie: cookieOf(res), userId: res.body.user.id, email: res.body.user.email, role: res.body.role };
}

export async function login(ctx, slug, email, password = PASSWORD) {
  const res = await ctx.req().post('/api/auth/login').send({ orgSlug: slug, email, password });
  return { res, token: res.body.accessToken, cookie: cookieOf(res) };
}

/** Authenticated request helper: call(ctx, token)('get', path, body?) */
export const as = (ctx, token) => (method, url, body) => {
  let r = ctx.req()[method](url).set('Authorization', `Bearer ${token}`);
  if (body !== undefined) r = r.send(body);
  return r;
};

export const mkEmployee = (over = {}) => ({ name: 'Test Person', email: `t${Math.random().toString(36).slice(2, 8)}@x.test`, department: 'Engineering', position: 'Dev', ...over });

/** Roles of an org (by name) - fetched through the API. */
export async function rolesOf(ctx, org) {
  const res = await as(ctx, org.token)('get', `/api/orgs/${org.orgId}/roles`);
  return Object.fromEntries(res.body.data.map((r) => [r.name, r]));
}

export async function addUser(ctx, org, roleName, email) {
  const roles = await rolesOf(ctx, org);
  const res = await as(ctx, org.token)('post', `/api/orgs/${org.orgId}/users`, { name: `${roleName} User`, email, password: PASSWORD, roleId: roles[roleName]._id });
  if (res.status !== 201) throw new Error(`addUser failed ${res.status} ${JSON.stringify(res.body)}`);
  const l = await login(ctx, org.slug, email);
  return { token: l.token, cookie: l.cookie, id: res.body.id, email };
}
