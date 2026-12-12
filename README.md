# Tenantly — Real-Time Multi-Tenant SaaS Platform (MERN)

Organizations manage **employees, projects, financial records and confidential documents** in one platform,
with hard tenant isolation, JWT + rotating refresh tokens, per-organization RBAC, Socket.IO notifications,
audit logging, encrypted file storage and web-attack hardening.

```
backend/   Express 4 · Mongoose 8 · Socket.IO · Zod        (the security-critical part)
frontend/  React 18 · Vite · React Router · socket.io-client (incl. a "Security Lab" attack page)
```

## Run it

Prerequisites: Node 18+, a MongoDB (local `mongod`, Docker, or an Atlas URI).

```bash
# 1) backend
cd backend
cp .env.example .env            # set MONGO_URI; keep SEED_DEMO=true DEMO_MODE=true for the demo
npm install
npm run dev                     # API on :4000, seeds two demo orgs (Acme, Globex)

# 2) frontend (second terminal)
cd frontend && npm install && npm run dev      # http://localhost:5173

# 3) tests (spin up their own throw-away MongoDB via mongodb-memory-server)
cd backend && npm test                       # or: TEST_MONGO_URI="mongodb://..." npm test (any reachable MongoDB)
```

Demo logins (password `Passw0rd!Demo1`): org slug `acme` → `alice@acme.test` (Admin), `manager@acme.test`,
`finance@acme.test`, `staff@acme.test`; org slug `globex` → `gina@globex.test` (Admin) etc.

---

## The critical challenge — "Org A user changes the org id to read Org B's employees"

> *Even if the frontend is manipulated, the backend must refuse.*

The backend **never trusts any organization id that comes from the client.** The tenant of a request is
derived from the signed token and re-verified against the database; every client-supplied org reference is
only a *claim* that must match. Three independent layers enforce this, so a bug in one does not leak data:

| Layer | Where | What it does |
|---|---|---|
| **1. Identity** | `middleware/auth.js` | Verifies JWT (HS256 pinned, issuer, audience, expiry), then loads the **session** and **user from the DB inside the token's org**. A token naming an org the user doesn't belong to → `401`. Role/permissions are read fresh from the DB on every request. |
| **2. Request guard** | `middleware/tenantGuard.js` | Every place a client can name a tenant — `:orgId` in the URL, query string, JSON body (any depth), multipart fields, `X-Org-Id` / `X-Tenant-Id` headers — must equal the authenticated org. Mismatch or a non-string (`{"$ne":null}`) → `403 TENANT_MISMATCH`, audit entry, real-time alert to org admins, strike counter → automatic session revocation. |
| **3. Data layer** | `models/plugins/tenant.js` | A Mongoose plugin on every tenant collection stamps `org = <tenant from AsyncLocalStorage>` onto **every** find / update / delete / count / aggregate / save — *overriding* any `org` in the filter — makes `org` immutable, and **refuses to run with no tenant context** (fail closed). Route handlers never mention an org id, so a forgotten `.where({org})` is impossible. |

Result by attack type:

| Attacker action (with a valid Org-A token) | Result |
|---|---|
| `GET /api/orgs/<ORG_B>/employees` (id swapped in URL) | **403** `TENANT_MISMATCH` + audit + alert |
| Own URL, but `?orgId=<B>` / `X-Org-Id: <B>` / body `{"org":"<B>"}` / nested `{"meta":{"tenantId":"<B>"}}` | **403** |
| `{"org":{"$ne":null}}`, `?org[$ne]=x` (operator injection) | **403** / **400** |
| Own URL, but Org-B **record id** (`/api/orgs/<A>/employees/<B_EMP_ID>`) — IDOR | **404** (does not even confirm it exists); PATCH/DELETE also 404 and change nothing |
| Cross-references (finance → B's project, project member = B's user, role from B) | **400** — references are validated inside the caller's tenant |
| Forged token: wrong secret, `alg:none`, edited payload | **401** |
| *Correctly signed* token claiming org B for an org-A user (simulates a leaked signing key) | **401** — layer 1 re-checks the DB |
| Handler bug simulation: `Employee.find({org: B})` | returns **only org A** rows (filter overridden); no tenant context ⇒ throws |
| Download another org's document / guess its id | **403** / **404**; files are also AES-256-GCM encrypted with a **per-tenant key**, so even a file copied between tenants will not decrypt |
| Socket.IO: subscribe to another org | impossible — rooms are server-assigned from the verified token; no client "join" event exists |
| Keep trying | after 5 attempts / 10 min the session is **revoked** and its sockets disconnected |

### Reproduce it yourself (no frontend needed)

```bash
API=http://localhost:4000
# log in as Acme's admin
TOKEN=$(curl -s $API/api/auth/login -H 'content-type: application/json' \
  -d '{"orgSlug":"acme","email":"alice@acme.test","password":"Passw0rd!Demo1"}' | jq -r .accessToken)
ACME=$(curl -s $API/api/auth/me -H "authorization: Bearer $TOKEN" | jq -r .org.id)
# log in as Globex, grab ITS org id (the "victim")
GTOKEN=$(curl -s $API/api/auth/login -H 'content-type: application/json' \
  -d '{"orgSlug":"globex","email":"gina@globex.test","password":"Passw0rd!Demo1"}' | jq -r .accessToken)
GLOBEX=$(curl -s $API/api/auth/me -H "authorization: Bearer $GTOKEN" | jq -r .org.id)

# the attack: Acme's token, Globex's org id
curl -i $API/api/orgs/$GLOBEX/employees -H "authorization: Bearer $TOKEN"
#  -> HTTP/1.1 403  {"error":"TENANT_MISMATCH","message":"You do not have access to this organization"}

# smuggle it elsewhere
curl -i "$API/api/orgs/$ACME/employees?orgId=$GLOBEX" -H "authorization: Bearer $TOKEN"                 # 403
curl -i $API/api/orgs/$ACME/employees -H "authorization: Bearer $TOKEN" -H "X-Org-Id: $GLOBEX"           # 403
# then look at the evidence in Acme's audit log
curl -s "$API/api/orgs/$ACME/audit-logs?action=SECURITY_CROSS_TENANT_ATTEMPT" -H "authorization: Bearer $TOKEN" | jq '.data[0]'
```

In the UI: log in as Acme → **Security → Security lab**. Every attack is a button (or craft your own request,
editing the org id by hand); each response is shown as 🛡 BLOCKED / ⚠ ALLOWED. Watch the toast + bell
notification arrive live for Acme's admin when an attempt is blocked.

The same scenarios are automated in `backend/test/tenant-isolation.test.js`.

---

## Requirement map

| # | Requirement | Implementation |
|---|---|---|
| 1 | Complete MERN app | `backend/` (Express+Mongo), `frontend/` (React) |
| 2 | Multi-tenant architecture | Shared DB, `org` discriminator on every tenant collection, enforced by the tenant plugin + guard (above); login is scoped by org slug so the same email can exist in several orgs |
| 3 | JWT + refresh tokens | 15-min access JWT (in JS memory only). Refresh token is opaque (`org.session.secret`), stored **hashed**, delivered as `httpOnly; SameSite=Strict; Path=/api/auth` cookie, **rotated on every use**, with **reuse detection** (replay of a rotated token revokes the session), sliding 7-day idle + 30-day absolute lifetime, `X-Requested-With` CSRF check |
| 4 | Org-specific roles & permissions | `Role` is per-organization; 19 fine-grained permissions; default Admin/Manager/Finance/Employee roles seeded per org, custom roles creatable; permissions re-read on every request (changes are instant); no privilege escalation (can't grant what you lack, can't edit admins, last admin protected); field-level security (salary); separation of duties (can't approve own finance record) |
| 5 | Real-time notifications | Socket.IO, authenticated handshake, server-assigned rooms (`org`, `user`, `session`); persisted notifications + bell/toasts; live data events (`employee:created`, …); security alerts |
| 6 | Search / filter / pagination | Shared declarative query parser: `q` search across fields, typed filters (enum/number/date/id), whitelisted sorting, `page`/`limit` (capped 100) with `meta{total,totalPages,hasNext}`; regex-escaped, operator-injection rejected |
| 7 | Audit logs | Append-only (`AuditLog` rejects update/delete), records actor, IP, UA, status (`success/denied/failure`), metadata for logins, failures, CRUD, role/user changes, finance decisions, file access, permission denials, cross-tenant attempts, token reuse. Searchable/filterable UI |
| 8 | File uploads w/ access control | Extension allow-list + **magic-byte** sniffing, 5 MB cap, random storage names, per-tenant folder outside any web root, **AES-256-GCM encryption at rest with per-tenant HKDF key**, authenticated download only, doc-level ACL (`org` / `restricted` roles / `private`), `attachment` + `nosniff` + sandbox CSP |
| 9 | Session mgmt & revocation | Session per login; **access token carries session id and is checked against the DB every request** ⇒ logout / revoke / suspend / role change / password change kill tokens immediately; list & revoke own sessions; admin revoke; logout-all; live sockets disconnected on revoke |
| 10 | Rate limiting & web attacks | `express-rate-limit` (global, auth, register, upload), account lock-out, `helmet` (CSP/HSTS/nosniff/frameguard), strict CORS allow-list, `express-mongo-sanitize`, `hpp`, Zod **strict** schemas (mass-assignment), body-size cap, regex escaping, `<>` stripping, uniform login errors + timing equalisation (no user enumeration), no stack traces, bcrypt(12), prod refuses to start without secrets |

## API sketch

```
POST /api/auth/register | login | refresh | logout | logout-all | change-password
GET  /api/auth/me | sessions        DELETE /api/auth/sessions/:id
/api/orgs/:orgId/{dashboard,employees,projects,finance,documents,users,roles,audit-logs,notifications}
   list:   GET ?q=&<filters>&sort=&order=&page=&limit=
   finance extras: GET /summary · POST /:id/approve|reject
   documents: POST (multipart: file, visibility, allowedRoles) · GET /:id/download · PATCH · DELETE
   users: POST/PATCH/DELETE · POST /:id/revoke-sessions
```

## Tests

`cd backend && npm test` — uses `mongodb-memory-server` (downloads a `mongod` once), or set `TEST_MONGO_URI` to run against any MongoDB/Atlas (a throw-away database is created and dropped). Files:
`tenant-isolation` (the critical challenge), `auth` (JWT/refresh/revocation/lock-out), `features`
(RBAC, search/pagination, audit, finance, sockets, uploads), `hardening` (rate limits, headers, CORS, injection).

## Production notes

Set `NODE_ENV=production`, `JWT_ACCESS_SECRET`, `FILE_ENCRYPTION_KEY` (≥32 chars; the app refuses to boot otherwise),
`CLIENT_ORIGINS`, `TRUST_PROXY`, serve over HTTPS (refresh cookie becomes `Secure`), and leave `DEMO_MODE` off
(the demo endpoint is hard-disabled in production). Rate-limit and strike counters are in-memory — use a
shared store (Redis) and the Socket.IO Redis adapter when running multiple instances. For stronger isolation
at scale, the plugin design lets you move large tenants to their own database without touching handlers.

## Deliverables

| Deliverable | Where |
|---|---|
| Working application | `backend/` + `frontend/` (run instructions above) |
| Architecture diagram | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (Mermaid, renders on GitHub) |
| Database design | [`docs/DATABASE.md`](docs/DATABASE.md) (ER diagram, indexes, integrity rules) |
| API documentation | [`docs/API.md`](docs/API.md) |
| Test report | run `cd backend && npm run test:report` → writes `TEST_REPORT.md` with the real results |
| Live demonstration | [`docs/DEMO.md`](docs/DEMO.md) (10-minute script incl. the cross-tenant attack) |
| GitHub repository | push this folder (see below) |
