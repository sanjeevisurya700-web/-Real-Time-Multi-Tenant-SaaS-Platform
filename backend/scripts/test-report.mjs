// Runs the real test suite and writes ../TEST_REPORT.md with the genuine output.
// Usage: npm run test:report   (set TEST_MONGO_URI to use an external MongoDB)
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const started = new Date();
const r = spawnSync(process.execPath, ['--test', '--test-concurrency=1', '--test-reporter=spec', 'test/'], {
  cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
});
const out = (r.stdout || '') + (r.stderr || '');
const num = (k) => (out.match(new RegExp(`^ℹ ${k} (\\d+)`, 'm')) || [])[1] ?? '?';
const suites = {
  'tenant-isolation.test.js': 'Critical challenge: cross-tenant access, forged tokens, data-layer isolation, detection',
  'auth.test.js': 'JWT, refresh rotation & reuse detection, sessions, revocation, lock-out',
  'features.test.js': 'RBAC, search/filter/pagination, audit logs, finance, sockets, secure uploads',
  'hardening.test.js': 'Rate limiting, headers, CORS, injection, error handling',
};
const md = `# Test report

- Generated: ${started.toISOString()}
- Node: ${process.version} · ${process.platform}
- Database: ${process.env.TEST_MONGO_URI ? 'external MongoDB (TEST_MONGO_URI)' : 'mongodb-memory-server'}
- **Result: ${r.status === 0 ? 'PASS' : 'FAIL'}** — tests ${num('tests')}, passed ${num('pass')}, failed ${num('fail')}, skipped ${num('skipped')}, duration ${num('duration_ms')} ms

## Suites
${Object.entries(suites).map(([f, d]) => `- \`test/${f}\` — ${d}`).join('\n')}

## Full output
\`\`\`
${out.trim()}
\`\`\`
`;
fs.writeFileSync(path.join(root, '..', 'TEST_REPORT.md'), md);
console.log(`Wrote TEST_REPORT.md (exit ${r.status})`);
process.exit(r.status ?? 1);
