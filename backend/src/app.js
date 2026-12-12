import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';
import { authenticate } from './middleware/auth.js';
import { tenantGuard } from './middleware/tenantGuard.js';
import { securityMiddleware } from './middleware/security.js';
import { authRouter } from './routes/auth.js';
import { employeesRouter } from './routes/employees.js';
import { projectsRouter } from './routes/projects.js';
import { financeRouter } from './routes/finance.js';
import { documentsRouter } from './routes/documents.js';
import { usersRouter, rolesRouter } from './routes/users.js';
import { auditRouter, notificationsRouter, dashboardRouter } from './routes/misc.js';
import { demoRouter } from './routes/demo.js';

export function createApp(opts = {}) {
  const app = express();
  const rl = securityMiddleware(app, opts);

  app.get('/api/health', (_req, res) => res.json({ ok: true }));
  app.use('/api/auth', authRouter(rl));
  if (config.demoMode) app.use('/api/demo', demoRouter());

  /**
   * Every tenant-scoped resource lives under /api/orgs/:orgId/...
   *   authenticate  -> who are you, and which org do you REALLY belong to (from token + DB)
   *   tenantGuard   -> :orgId / query / body / headers must not claim any other org
   * Handlers then run inside a tenant context derived from the token, and the Mongoose tenant
   * plugin appends `org = <your org>` to every query regardless of what the handler wrote.
   */
  const org = express.Router({ mergeParams: true });
  org.use('/dashboard', dashboardRouter());
  org.use('/employees', employeesRouter());
  org.use('/projects', projectsRouter());
  org.use('/finance', financeRouter());
  org.use('/documents', documentsRouter(rl));
  org.use('/users', usersRouter());
  org.use('/roles', rolesRouter());
  org.use('/audit-logs', auditRouter());
  org.use('/notifications', notificationsRouter());
  app.use('/api/orgs/:orgId', authenticate, tenantGuard, org);

  // Serve the built SPA in production-style single-server deployments.
  const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../frontend/dist');
  if (fs.existsSync(dist)) {
    app.use(express.static(dist));
    app.get(/^\/(?!api|socket\.io).*/, (_req, res) => res.sendFile(path.join(dist, 'index.html')));
  }

  app.use('/api', (_req, res) => res.status(404).json({ error: 'NOT_FOUND', message: 'Route not found' }));

  // Central error handler: never leaks stack traces or driver internals.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, _next) => {
    let status = err.status || 500, code = err.code, message = err.message, details = err.details;
    if (err.name === 'MulterError') { status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400; code = err.code; message = 'Upload rejected: ' + err.message; }
    else if (err.type === 'entity.too.large') { status = 413; code = 'PAYLOAD_TOO_LARGE'; message = 'Request body too large'; }
    else if (err.type === 'entity.parse.failed') { status = 400; code = 'BAD_JSON'; message = 'Malformed JSON'; }
    else if (err.code === 11000) { status = 409; code = 'DUPLICATE'; message = 'A record with these unique values already exists'; details = undefined; }
    else if (err.name === 'ValidationError' || err.name === 'CastError') { status = 400; code = 'VALIDATION_ERROR'; message = 'Invalid data'; }
    else if (!err.status) { console.error('[error]', req.method, req.originalUrl, err); status = 500; code = 'INTERNAL'; message = 'Internal server error'; details = undefined; }
    res.status(status).json({ error: code || 'ERROR', message, ...(details && { details }) });
  });

  return app;
}
