import helmet from 'helmet';
import cors from 'cors';
import hpp from 'hpp';
import mongoSanitize from 'express-mongo-sanitize';
import cookieParser from 'cookie-parser';
import { rateLimit } from 'express-rate-limit';
import express from 'express';
import { config } from '../config.js';

export function limiter(max, windowMs, message) {
  return rateLimit({
    windowMs, max, standardHeaders: true, legacyHeaders: false,
    handler: (_req, res) => res.status(429).json({ error: 'RATE_LIMITED', message }),
  });
}

/** Global hardening middleware, in the order they must run. */
export function securityMiddleware(app, opts = {}) {
  const rl = { ...config.rateLimit, ...opts.rateLimit };
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);
  app.use(helmet({ crossOriginResourcePolicy: { policy: 'same-site' } })); // CSP, HSTS, nosniff, frameguard...
  app.use(cors({
    origin: (o, cb) => cb(null, !o || config.clientOrigins.includes(o)), // explicit allow-list, no wildcard
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With', 'X-Org-Id'],
  }));
  app.use('/api', limiter(rl.globalMax, rl.windowMs, 'Too many requests, slow down.'));
  app.use(express.json({ limit: '100kb' })); // body-size cap
  app.use(cookieParser());
  app.use(mongoSanitize({ replaceWith: '_' })); // strips $-operators / dotted keys => NoSQL-injection
  app.use(hpp()); // HTTP parameter pollution
  return rl;
}
