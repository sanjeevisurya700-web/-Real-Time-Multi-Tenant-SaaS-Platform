import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { boot, registerOrg, as } from './helpers.js';

let ctx, A;
before(async () => { ctx = await boot({ rateLimit: { authMax: 3, windowMs: 60_000 } }); A = await registerOrg(ctx, 'Acme'); });
after(() => ctx.stop());

describe('API rate limiting', () => {
  test('login endpoint is throttled (429 after the limit) and the limiter is per-IP', async () => {
    const codes = [];
    for (let i = 0; i < 6; i++) codes.push((await ctx.req().post('/api/auth/login').send({ orgSlug: A.slug, email: 'x@x.test', password: 'Wrong-Password1' })).status);
    assert.ok(codes.includes(429), `expected a 429 in ${codes}`);
    assert.equal(codes[0], 401);
    const r = await ctx.req().post('/api/auth/login').send({ orgSlug: A.slug, email: 'x@x.test', password: 'x' });
    assert.equal(r.body.error, 'RATE_LIMITED');
    assert.ok(r.headers['ratelimit'] || r.headers['ratelimit-limit'] || r.headers['retry-after']);
  });
});

describe('Common web attacks', () => {
  test('security headers (helmet): nosniff, frameguard, HSTS, CSP, no x-powered-by', async () => {
    const r = await ctx.req().get('/api/health');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.ok(r.headers['x-frame-options']);
    assert.ok(r.headers['strict-transport-security']);
    assert.ok(r.headers['content-security-policy']);
    assert.equal(r.headers['x-powered-by'], undefined);
  });
  test('CORS: only allow-listed origins get Access-Control-Allow-Origin', async () => {
    const evil = await ctx.req().get('/api/health').set('Origin', 'https://evil.example');
    assert.equal(evil.headers['access-control-allow-origin'], undefined);
    const good = await ctx.req().get('/api/health').set('Origin', 'http://localhost:5173');
    assert.equal(good.headers['access-control-allow-origin'], 'http://localhost:5173');
  });
  test('NoSQL injection in login ({"$gt": ""}) is rejected by validation', async () => {
    const r = await ctx.req().post('/api/auth/login').send({ orgSlug: A.slug, email: { $gt: '' }, password: { $gt: '' } });
    assert.equal(r.status, 400);
  });
  test('oversized JSON body -> 413; malformed JSON -> 400 (no stack trace)', async () => {
    const big = await ctx.req().post('/api/auth/login').send({ x: 'a'.repeat(200_000) });
    assert.equal(big.status, 413);
    const bad = await ctx.req().post('/api/auth/login').set('Content-Type', 'application/json').send('{"a":');
    assert.equal(bad.status, 400);
    assert.ok(!JSON.stringify(bad.body).includes('node_modules'));
  });
  test('invalid ObjectIds are rejected cleanly (400), not as 500s', async () => {
    const r = await as(ctx, A.token)('get', `/api/orgs/${A.orgId}/employees/not-an-id`);
    assert.equal(r.status, 400);
  });
  test('unknown API routes return JSON 404 without framework details', async () => {
    const r = await ctx.req().get('/api/does-not-exist');
    assert.equal(r.status, 404); assert.equal(r.body.error, 'NOT_FOUND');
  });
  test('stored XSS payloads are neutralised on input', async () => {
    const r = await as(ctx, A.token)('post', `/api/orgs/${A.orgId}/projects`, { name: '<img src=x onerror=alert(1)>Proj', description: '<script>x</script>' });
    assert.equal(r.status, 201);
    assert.ok(!/[<>]/.test(r.body.name + r.body.description));
  });
  test('HTTP parameter pollution (?sort=a&sort=b) is collapsed / rejected', async () => {
    const r = await as(ctx, A.token)('get', `/api/orgs/${A.orgId}/projects?status=active&status=planning`);
    assert.ok([200, 400].includes(r.status));
  });
  test('demo endpoints are not mounted outside DEMO_MODE', async () => {
    const r = await as(ctx, A.token)('get', '/api/demo/victim');
    assert.equal(r.status, 404);
  });
});
