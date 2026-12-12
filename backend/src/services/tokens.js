import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { config } from '../config.js';
import { Session } from '../models/index.js';
import { runWithTenant } from '../models/plugins/tenant.js';
import { disconnectSession } from './realtime.js';

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const eq = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const days = (n) => new Date(Date.now() + n * 864e5);

export const signAccess = ({ userId, orgId, sid }) =>
  jwt.sign({ org: String(orgId), sid: String(sid) }, config.jwt.accessSecret, {
    algorithm: 'HS256', subject: String(userId), expiresIn: config.jwt.accessTtl,
    issuer: config.jwt.issuer, audience: config.jwt.audience,
  });

export const verifyAccess = (token) =>
  jwt.verify(token, config.jwt.accessSecret, { algorithms: ['HS256'], issuer: config.jwt.issuer, audience: config.jwt.audience });

// Refresh token = "<orgId>.<sessionId>.<random secret>" (opaque to the client). Only a SHA-256 hash is stored.
const mkRefresh = (orgId, sid) => {
  const secret = crypto.randomBytes(32).toString('base64url');
  return { token: `${orgId}.${sid}.${secret}`, hash: sha(secret) };
};

export async function createSession({ userId, orgId, ip, userAgent }) {
  return runWithTenant(orgId, async () => {
    const session = new Session({
      user: userId, ip, userAgent, lastUsedAt: new Date(),
      expiresAt: days(config.refresh.idleDays), absoluteExpiresAt: days(config.refresh.absoluteDays),
      refreshHash: 'pending',
    });
    const { token, hash } = mkRefresh(orgId, session._id);
    session.refreshHash = hash;
    await session.save();
    return { session, refreshToken: token, accessToken: signAccess({ userId, orgId, sid: session._id }) };
  });
}

export async function revokeSession(orgId, sid, reason) {
  await runWithTenant(orgId, () =>
    Session.updateOne({ _id: sid, revokedAt: { $exists: false } }, { revokedAt: new Date(), revokedReason: reason })
  );
  disconnectSession(sid); // kill live websockets immediately
}

export async function revokeAllForUser(orgId, userId, reason, exceptSid) {
  const sessions = await runWithTenant(orgId, async () => {
    const list = await Session.find({ user: userId, revokedAt: { $exists: false }, ...(exceptSid ? { _id: { $ne: exceptSid } } : {}) }).select('_id');
    await Session.updateMany({ _id: { $in: list.map((s) => s._id) } }, { revokedAt: new Date(), revokedReason: reason });
    return list;
  });
  sessions.forEach((s) => disconnectSession(String(s._id)));
  return sessions.length;
}

/**
 * Rotate a refresh token. Returns {status:'ok', ...} | {status:'invalid'} | {status:'reuse', session}.
 * Reuse of an already-rotated token means it was stolen -> the whole session is revoked.
 */
export async function rotateRefresh(raw, { ip, userAgent }) {
  const parts = typeof raw === 'string' ? raw.split('.') : [];
  if (parts.length !== 3 || !/^[a-f\d]{24}$/i.test(parts[0]) || !/^[a-f\d]{24}$/i.test(parts[1])) return { status: 'invalid' };
  const [orgId, sid, secret] = parts;
  const presented = sha(secret);

  return runWithTenant(orgId, async () => {
    const s = await Session.findById(sid);
    if (!s || s.revokedAt) return { status: 'invalid' };
    const now = new Date();
    if (s.expiresAt < now || s.absoluteExpiresAt < now) return { status: 'invalid' };

    if (s.prevHashes.some((p) => eq(p, presented))) {
      await Session.updateOne({ _id: sid }, { revokedAt: now, revokedReason: 'refresh_token_reuse' });
      disconnectSession(sid);
      return { status: 'reuse', session: s };
    }
    if (!eq(s.refreshHash, presented)) return { status: 'invalid' };

    const next = mkRefresh(orgId, sid);
    // Atomic compare-and-swap so two parallel refreshes can't both succeed.
    const updated = await Session.findOneAndUpdate(
      { _id: sid, refreshHash: s.refreshHash, revokedAt: { $exists: false } },
      {
        refreshHash: next.hash, lastUsedAt: now, ip, userAgent,
        expiresAt: new Date(Math.min(days(config.refresh.idleDays), s.absoluteExpiresAt)),
        $push: { prevHashes: { $each: [s.refreshHash], $slice: -10 } },
      },
      { new: true }
    );
    if (!updated) return { status: 'invalid' };
    return { status: 'ok', session: updated, refreshToken: next.token, accessToken: signAccess({ userId: s.user, orgId, sid }) };
  });
}
