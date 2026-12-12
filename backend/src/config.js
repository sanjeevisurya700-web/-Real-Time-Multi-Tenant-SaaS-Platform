import 'dotenv/config';
import crypto from 'node:crypto';

const prod = process.env.NODE_ENV === 'production';

// In production every secret MUST be supplied. In dev/test we generate ephemeral ones.
function secret(name) {
  const v = process.env[name];
  if (v) {
    if (prod && v.length < 32) throw new Error(`${name} must be at least 32 chars in production`);
    return v;
  }
  if (prod) throw new Error(`${name} is required in production`);
  return crypto.randomBytes(48).toString('hex');
}
const int = (n, d) => (process.env[n] ? parseInt(process.env[n], 10) : d);

export const config = {
  env: process.env.NODE_ENV || 'development',
  prod,
  port: int('PORT', 4000),
  mongoUri: process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/tenantly',
  useMemoryDb: process.env.USE_MEMORY_DB === 'true',
  seedDemo: process.env.SEED_DEMO === 'true',
  demoMode: process.env.DEMO_MODE === 'true' && !prod, // never available in production
  clientOrigins: (process.env.CLIENT_ORIGINS || 'http://localhost:5173').split(',').map((s) => s.trim()),
  trustProxy: process.env.TRUST_PROXY ? Number(process.env.TRUST_PROXY) : 0,

  jwt: {
    accessSecret: secret('JWT_ACCESS_SECRET'),
    accessTtl: process.env.ACCESS_TOKEN_TTL || '15m',
    issuer: 'tenantly-api',
    audience: 'tenantly-clients',
  },
  refresh: {
    idleDays: int('REFRESH_IDLE_DAYS', 7), // sliding window
    absoluteDays: int('REFRESH_ABSOLUTE_DAYS', 30), // hard cap
    cookieName: 'rt',
  },
  fileEncryptionKey: secret('FILE_ENCRYPTION_KEY'),
  uploadDir: process.env.UPLOAD_DIR || 'uploads',
  maxUploadBytes: int('MAX_UPLOAD_BYTES', 5 * 1024 * 1024),

  rateLimit: {
    windowMs: int('RATE_WINDOW_MS', 15 * 60 * 1000),
    globalMax: int('RATE_GLOBAL_MAX', 600),
    authMax: int('RATE_AUTH_MAX', 20),
    registerMax: int('RATE_REGISTER_MAX', 10),
    uploadMax: int('RATE_UPLOAD_MAX', 60),
  },
  lockout: { maxFailures: 5, minutes: 15 },
  // After this many cross-tenant attempts in 10 minutes the session is revoked automatically.
  crossTenantStrikeLimit: int('CROSS_TENANT_STRIKES', 5),
};
