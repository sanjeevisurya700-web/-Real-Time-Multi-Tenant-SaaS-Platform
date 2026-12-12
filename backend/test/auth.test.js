import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { io as ioc } from 'socket.io-client';
import { boot, registerOrg, login, as, addUser, cookieOf, PASSWORD } from './helpers.js';

let ctx, A;
before(async () => { ctx = await boot(); A = await registerOrg(ctx, 'Acme'); });
after(() => ctx.stop());

const refresh = (cookie, headers = { 'X-Requested-With': 'XMLHttpRequest' }) => ctx.req().post('/api/auth/refresh').set(headers).set('Cookie', cookie);

describe('JWT + refresh tokens', () => {
  test('login issues a short-lived access token and an httpOnly SameSite=Strict refresh cookie', async () => {
    const { res } = await login(ctx, A.slug, A.email);
    assert.equal(res.status, 200);
    const c = res.headers['set-cookie'][0];
    assert.match(c, /HttpOnly/i); assert.match(c, /SameSite=Strict/i); assert.match(c, /Path=\/api\/auth/);
    assert.ok(!('refreshToken' in res.body), 'refresh token is never exposed to JS');
    const payload = JSON.parse(Buffer.from(res.body.accessToken.split('.')[1], 'base64url'));
    assert.ok(payload.exp - payload.iat <= 15 * 60);
    assert.equal(payload.org, A.orgId);
  });

  test('wrong password, unknown user and unknown org all return the SAME generic error (no enumeration)', async () => {
    const bad = await ctx.req().post('/api/auth/login').send({ orgSlug: A.slug, email: A.email, password: 'Wrong-Password1' });
    const nouser = await ctx.req().post('/api/auth/login').send({ orgSlug: A.slug, email: 'nobody@acme.test', password: 'Wrong-Password1' });
    const noorg = await ctx.req().post('/api/auth/login').send({ orgSlug: 'nope', email: A.email, password: 'Wrong-Password1' });
    for (const r of [bad, nouser, noorg]) { assert.equal(r.status, 401); assert.equal(r.body.message, 'Invalid credentials'); }
  });

  test('same email in two organizations are independent accounts', async () => {
    const B = await registerOrg(ctx, 'Initech', { email: A.email });
    const l = await login(ctx, B.slug, A.email);
    assert.equal(l.res.status, 200);
    assert.equal(l.res.body.org.id, B.orgId);
  });

  test('refresh rotates the token; the response sets a NEW cookie', async () => {
    const { cookie } = await login(ctx, A.slug, A.email);
    const r = await refresh(cookie);
    assert.equal(r.status, 200);
    assert.ok(r.body.accessToken);
    assert.notEqual(cookieOf(r), cookie);
  });

  test('refresh requires the X-Requested-With header (CSRF defence)', async () => {
    const { cookie } = await login(ctx, A.slug, A.email);
    assert.equal((await refresh(cookie, {})).status, 403);
  });

  test('REUSE DETECTION: replaying an already-rotated refresh token revokes the whole session', async () => {
    const { token, cookie: c1 } = await login(ctx, A.slug, A.email);
    const r2 = await refresh(c1); const c2 = cookieOf(r2);
    assert.equal(r2.status, 200);
    assert.equal((await refresh(c1)).status, 401); // attacker replays the stolen old token
    assert.equal((await refresh(c2)).status, 401); // ...and the legitimate holder is cut off too
    assert.equal((await as(ctx, token)('get', '/api/auth/me')).status, 401); // original access token dead
    assert.equal((await as(ctx, r2.body.accessToken)('get', '/api/auth/me')).status, 401);
    const log = await as(ctx, A.token)('get', `/api/orgs/${A.orgId}/audit-logs?action=REFRESH_TOKEN_REUSE_DETECTED`);
    assert.ok(log.body.meta.total >= 1);
  });

  test('tampered / malformed refresh tokens are rejected', async () => {
    for (const bad of ['rt=garbage', `rt=${A.orgId}.${A.orgId}.deadbeef`, 'rt=']) assert.equal((await refresh(bad)).status, 401);
  });
});

describe('Session management & token revocation', () => {
  test('logout revokes the session: access token stops working IMMEDIATELY (not at expiry)', async () => {
    const { token, cookie } = await login(ctx, A.slug, A.email);
    assert.equal((await as(ctx, token)('get', '/api/auth/me')).status, 200);
    const out = await ctx.req().post('/api/auth/logout').set('X-Requested-With', 'x').set('Cookie', cookie);
    assert.equal(out.status, 200);
    assert.equal((await as(ctx, token)('get', '/api/auth/me')).status, 401);
    assert.equal((await refresh(cookie)).status, 401);
  });

  test('users can list and revoke their own sessions, but never someone else\'s', async () => {
    const u2 = await addUser(ctx, A, 'Employee', 'two@acme.test');
    const mine = await login(ctx, A.slug, A.email); // second device of admin
    const list = await as(ctx, A.token)('get', '/api/auth/sessions');
    assert.ok(list.body.data.length >= 2);
    assert.ok(list.body.data.some((s) => s.current));
    assert.ok(list.body.data.every((s) => !s.refreshHash), 'hashes never leave the server');
    const victimSession = (await as(ctx, u2.token)('get', '/api/auth/sessions')).body.data[0]._id;
    assert.equal((await as(ctx, A.token)('delete', `/api/auth/sessions/${victimSession}`)).status, 404);
    const other = list.body.data.find((s) => !s.current);
    assert.equal((await as(ctx, A.token)('delete', `/api/auth/sessions/${other._id}`)).status, 200);
    assert.ok(mine.token);
  });

  test('logout-all kills every session of the user', async () => {
    const o = await registerOrg(ctx, 'Logoutall'); // own org so the shared admin session of org A stays alive
    const d1 = await login(ctx, o.slug, o.email); const d2 = await login(ctx, o.slug, o.email);
    const r = await as(ctx, d1.token)('post', '/api/auth/logout-all');
    assert.ok(r.body.revoked >= 2);
    assert.equal((await as(ctx, d2.token)('get', '/api/auth/me')).status, 401);
  });

  test('changing the password revokes all OTHER sessions but keeps the current one', async () => {
    const o = await registerOrg(ctx, 'Pwchange');
    const other = await login(ctx, o.slug, o.email);
    const r = await as(ctx, o.token)('post', '/api/auth/change-password', { currentPassword: PASSWORD, newPassword: 'NewStr0ngPass!2' });
    assert.equal(r.status, 200);
    assert.ok(r.body.otherSessionsRevoked >= 1);
    assert.equal((await as(ctx, other.token)('get', '/api/auth/me')).status, 401);
    assert.equal((await as(ctx, o.token)('get', '/api/auth/me')).status, 200);
    assert.equal((await login(ctx, o.slug, o.email, 'NewStr0ngPass!2')).res.status, 200);
  });

  test('admin can revoke another user\'s sessions; suspended users are locked out at once', async () => {
    const u = await addUser(ctx, A, 'Employee', 'victim@acme.test');
    assert.equal((await as(ctx, u.token)('get', '/api/auth/me')).status, 200);
    const rev = await as(ctx, A.token)('post', `/api/orgs/${A.orgId}/users/${u.id}/revoke-sessions`);
    assert.equal(rev.status, 200);
    assert.equal((await as(ctx, u.token)('get', '/api/auth/me')).status, 401);
    const u2 = await login(ctx, A.slug, 'victim@acme.test');
    await as(ctx, A.token)('patch', `/api/orgs/${A.orgId}/users/${u.id}`, { status: 'suspended' });
    assert.equal((await as(ctx, u2.token)('get', '/api/auth/me')).status, 401);
    assert.equal((await login(ctx, A.slug, 'victim@acme.test')).res.status, 401);
  });

  test('revoking a session disconnects its live WebSocket', async () => {
    const l = await login(ctx, A.slug, A.email);
    const sock = ioc(ctx.url, { auth: { token: l.token }, transports: ['websocket'], reconnection: false });
    await new Promise((res, rej) => { sock.on('ready', res); sock.on('connect_error', rej); });
    const closed = new Promise((res) => sock.on('disconnect', res));
    await ctx.req().post('/api/auth/logout').set('X-Requested-With', 'x').set('Cookie', l.cookie);
    await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('socket stayed connected')), 3000))]);
  });

  test('sockets require a valid token', async () => {
    const s = ioc(ctx.url, { auth: { token: 'nope' }, transports: ['websocket'], reconnection: false });
    const err = await new Promise((res) => s.on('connect_error', res));
    assert.equal(err.message, 'unauthorized');
    s.close();
  });
});

describe('Brute force protection', () => {
  test('account locks after 5 bad passwords - even the right password is refused during lock-out', async () => {
    const o = await registerOrg(ctx, 'Lockme');
    for (let i = 0; i < 5; i++) await ctx.req().post('/api/auth/login').send({ orgSlug: o.slug, email: o.email, password: 'Bad-Password1' });
    assert.equal((await login(ctx, o.slug, o.email)).res.status, 401);
    const log = await as(ctx, o.token)('get', `/api/orgs/${o.orgId}/audit-logs?action=LOGIN_FAILED`);
    assert.ok(log.body.meta.total >= 5);
  });
  test('weak passwords are rejected at registration', async () => {
    const r = await ctx.req().post('/api/auth/register').send({ orgName: 'Weak', name: 'W', email: 'w@w.test', password: 'password' });
    assert.equal(r.status, 400);
  });
});
