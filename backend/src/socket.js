import { Server } from 'socket.io';
import { config } from './config.js';
import { loadAuth } from './middleware/auth.js';
import { setIO } from './services/realtime.js';
import { runWithTenant } from './models/plugins/tenant.js';
import { Notification } from './models/index.js';
import { verifyAccess } from './services/tokens.js';

/**
 * Real-time layer. Security properties:
 *  - handshake requires a valid access token AND a live (non-revoked) session
 *  - the tenant/user/session rooms are derived from the verified identity on the server;
 *    there is NO client-callable "join room" event, so a client cannot subscribe to another org
 *  - revoking a session (logout, admin action, token reuse, auto-revoke) disconnects its sockets
 *  - a socket never outlives its access token (re-connect with a fresh one)
 */
export function attachSocket(httpServer) {
  const io = new Server(httpServer, {
    cors: { origin: config.clientOrigins, credentials: true },
    maxHttpBufferSize: 1e4,
  });

  io.use(async (socket, next) => {
    try {
      const token = socket.handshake.auth?.token;
      if (typeof token !== 'string') throw new Error('no token');
      socket.data.auth = await loadAuth(token);
      socket.data.exp = verifyAccess(token).exp * 1000;
      next();
    } catch {
      next(new Error('unauthorized'));
    }
  });

  io.on('connection', (socket) => {
    const a = socket.data.auth;
    socket.join([`org:${a.orgId}`, `org:${a.orgId}:user:${a.userId}`, `sid:${a.sid}`]);

    const ttl = Math.max(0, socket.data.exp - Date.now());
    const timer = setTimeout(() => socket.disconnect(true), ttl);
    socket.on('disconnect', () => clearTimeout(timer));

    runWithTenant(a.orgId, () => Notification.countDocuments({ user: a.userId, readAt: { $exists: false } }))
      .then((unread) => socket.emit('ready', { orgId: a.orgId, unread }))
      .catch(() => {});
    // Deliberately no other inbound events are handled.
  });

  setIO(io);
  return io;
}
