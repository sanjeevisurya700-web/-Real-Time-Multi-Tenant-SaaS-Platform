import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { config } from '../config.js';
import { Organization, Session, User } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';
import { authenticate } from '../middleware/auth.js';
import { limiter } from '../middleware/security.js';
import { audit, clientInfo } from '../services/audit.js';
import { createOrganization, hashPassword } from '../services/orgs.js';
import { createSession, revokeAllForUser, revokeSession, rotateRefresh } from '../services/tokens.js';
import { notifyUsers } from '../services/notify.js';
import { wrap, h } from '../utils/async.js';
import { HttpError, unauthorized } from '../utils/errors.js';
import { email, objectId, password, text, validate } from '../utils/validate.js';

const cookieOpts = () => ({
  httpOnly: true, secure: config.prod, sameSite: 'strict', path: '/api/auth',
  maxAge: config.refresh.idleDays * 864e5,
});
const setRefreshCookie = (res, t) => res.cookie(config.refresh.cookieName, t, cookieOpts());
const clearRefreshCookie = (res) => res.clearCookie(config.refresh.cookieName, { ...cookieOpts(), maxAge: undefined });

// Cookie-authenticated endpoints require a custom header: a cross-site <form> cannot set it (CSRF defence).
const csrf = (req, _res, next) =>
  req.headers['x-requested-with'] ? next() : next(new HttpError(403, 'CSRF', 'Missing X-Requested-With header'));

const DUMMY_HASH = bcrypt.hashSync('timing-equaliser-Password1', 12);

export function authRouter(rl) {
  const r = Router();
  const authLimit = limiter(rl.authMax, rl.windowMs, 'Too many authentication attempts. Try again later.');
  const regLimit = limiter(rl.registerMax, rl.windowMs, 'Too many registrations from this IP.');

  const sessionPayload = (user, org, role, accessToken) => ({
    accessToken,
    user: { id: user._id, name: user.name, email: user.email },
    org: { id: org._id, name: org.name, slug: org.slug },
    role: { id: role._id, name: role.name },
    permissions: role.permissions,
  });

  r.post('/register', regLimit,
    validate(z.object({ orgName: text(100), name: text(100), email, password }).strict()),
    wrap(async (req, res) => {
      const { org, user } = await createOrganization(req.body);
      const { accessToken, refreshToken } = await createSession({ userId: user._id, orgId: org._id, ...clientInfo(req) });
      const role = await runWithTenant(org._id, () => User.findById(user._id).populate('role').then((u) => u.role));
      await audit(req, 'ORG_REGISTERED', { orgId: org._id, actor: user._id, actorEmail: user.email, resource: 'organization', resourceId: org._id });
      setRefreshCookie(res, refreshToken);
      res.status(201).json(sessionPayload(user, org, role, accessToken));
    }));

  r.post('/login', authLimit,
    validate(z.object({ orgSlug: z.string().trim().toLowerCase().max(60), email, password: z.string().max(128) }).strict()),
    wrap(async (req, res) => {
      const { orgSlug, email: em, password: pw } = req.body;
      const org = await Organization.findOne({ slug: orgSlug, status: 'active' });
      const fail = async (reason, user) => {
        await audit(req, 'LOGIN_FAILED', { orgId: org._id, status: 'failure', actor: user?._id, actorEmail: em, resource: 'session', meta: { reason } });
        throw unauthorized('Invalid credentials'); // identical message for every failure => no user enumeration
      };
      if (!org) { await bcrypt.compare(pw, DUMMY_HASH); throw unauthorized('Invalid credentials'); }

      const user = await runWithTenant(org._id, () => User.findOne({ email: em }).select('+passwordHash').populate('role'));
      if (!user) { await bcrypt.compare(pw, DUMMY_HASH); return fail('unknown_user'); }
      if (user.lockUntil && user.lockUntil > new Date()) { await bcrypt.compare(pw, DUMMY_HASH); return fail('locked', user); }
      const ok = await bcrypt.compare(pw, user.passwordHash);
      if (!ok) {
        await runWithTenant(org._id, async () => {
          const failed = user.failedLogins + 1;
          const lock = failed >= config.lockout.maxFailures ? new Date(Date.now() + config.lockout.minutes * 60000) : undefined;
          await User.updateOne({ _id: user._id }, { failedLogins: lock ? 0 : failed, ...(lock && { lockUntil: lock }) });
        });
        return fail('bad_password', user);
      }
      if (user.status !== 'active') return fail('suspended', user);

      await runWithTenant(org._id, () => User.updateOne({ _id: user._id }, { failedLogins: 0, $unset: { lockUntil: 1 }, lastLoginAt: new Date() }));
      const { accessToken, refreshToken, session } = await createSession({ userId: user._id, orgId: org._id, ...clientInfo(req) });
      await audit(req, 'LOGIN_SUCCESS', { orgId: org._id, actor: user._id, actorEmail: user.email, resource: 'session', resourceId: session._id });
      setRefreshCookie(res, refreshToken);
      res.json(sessionPayload(user, org, user.role, accessToken));
    }));

  r.post('/refresh', csrf, authLimit, wrap(async (req, res) => {
    const raw = req.cookies?.[config.refresh.cookieName];
    const out = await rotateRefresh(raw, clientInfo(req));
    if (out.status === 'reuse') {
      const orgId = String(out.session.org);
      await audit(req, 'REFRESH_TOKEN_REUSE_DETECTED', { orgId, actor: out.session.user, status: 'denied', resource: 'session', resourceId: out.session._id });
      notifyUsers(orgId, [out.session.user], { type: 'security', title: 'Session revoked', message: 'A refresh token was reused; the session was terminated for your safety.' }).catch(() => {});
    }
    if (out.status !== 'ok') { clearRefreshCookie(res); throw unauthorized('Session expired'); }
    const orgId = String(out.session.org);
    const user = await runWithTenant(orgId, () => User.findById(out.session.user).populate('role'));
    if (!user || user.status !== 'active') { await revokeSession(orgId, out.session._id, 'user_inactive'); clearRefreshCookie(res); throw unauthorized('Session expired'); }
    const org = await Organization.findById(orgId);
    setRefreshCookie(res, out.refreshToken);
    res.json(sessionPayload(user, org, user.role, out.accessToken));
  }));

  r.post('/logout', csrf, wrap(async (req, res) => {
    const parts = (req.cookies?.[config.refresh.cookieName] || '').split('.');
    if (parts.length === 3 && /^[a-f\d]{24}$/i.test(parts[0]) && /^[a-f\d]{24}$/i.test(parts[1])) {
      await revokeSession(parts[0], parts[1], 'logout');
      await audit(req, 'LOGOUT', { orgId: parts[0], resource: 'session', resourceId: parts[1], actorEmail: undefined });
    }
    clearRefreshCookie(res);
    res.json({ ok: true });
  }));

  // ---- authenticated self-service ----
  r.get('/me', authenticate, h(async (req, res) => {
    const org = await Organization.findById(req.auth.orgId);
    res.json({ user: req.auth.user, org: { id: org._id, name: org.name, slug: org.slug }, role: { id: req.auth.roleId, name: req.auth.roleName }, permissions: req.auth.permissions });
  }));

  r.get('/sessions', authenticate, h(async (req, res) => {
    const list = await Session.find({ user: req.auth.userId, revokedAt: { $exists: false }, expiresAt: { $gt: new Date() } }).sort({ lastUsedAt: -1 }).select('-refreshHash -prevHashes').lean();
    res.json({ data: list.map((s) => ({ ...s, current: String(s._id) === req.auth.sid })) });
  }));

  r.delete('/sessions/:id', authenticate, h(async (req, res) => {
    if (!/^[a-f\d]{24}$/i.test(req.params.id)) throw new HttpError(400, 'BAD_ID', 'Invalid id');
    const s = await Session.findOne({ _id: req.params.id, user: req.auth.userId }); // only your own sessions
    if (!s) throw new HttpError(404, 'NOT_FOUND', 'Session not found');
    await revokeSession(req.auth.orgId, s._id, 'user_revoked');
    await audit(req, 'SESSION_REVOKED', { resource: 'session', resourceId: s._id });
    res.json({ ok: true });
  }));

  r.post('/logout-all', authenticate, h(async (req, res) => {
    const n = await revokeAllForUser(req.auth.orgId, req.auth.userId, 'logout_all');
    await audit(req, 'LOGOUT_ALL', { resource: 'session', meta: { revoked: n } });
    clearRefreshCookie(res);
    res.json({ revoked: n });
  }));

  r.post('/change-password', authenticate, authLimit,
    validate(z.object({ currentPassword: z.string().max(128), newPassword: password }).strict()),
    h(async (req, res) => {
      const u = await User.findById(req.auth.userId).select('+passwordHash');
      if (!(await bcrypt.compare(req.body.currentPassword, u.passwordHash))) throw new HttpError(400, 'BAD_PASSWORD', 'Current password is incorrect');
      await User.updateOne({ _id: u._id }, { passwordHash: await hashPassword(req.body.newPassword), passwordChangedAt: new Date() });
      const n = await revokeAllForUser(req.auth.orgId, u._id, 'password_changed', req.auth.sid); // kick every other device
      await audit(req, 'PASSWORD_CHANGED', { resource: 'user', resourceId: u._id, meta: { otherSessionsRevoked: n } });
      res.json({ ok: true, otherSessionsRevoked: n });
    }));

  return r;
}
