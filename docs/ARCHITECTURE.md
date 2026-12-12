# Architecture

## 1. System context

```mermaid
flowchart LR
  subgraph Browser["Browser (React SPA)"]
    UI[Pages: Employees, Projects, Finance,<br/>Documents, Team, Audit, Security Lab]
    MEM[(Access JWT<br/>in memory only)]
    CK[(Refresh token<br/>httpOnly SameSite=Strict cookie)]
    WS[socket.io-client]
  end

  subgraph API["Node.js / Express API"]
    direction TB
    SEC["Security middleware<br/>helmet · CORS allow-list · rate limit ·<br/>body cap · mongo-sanitize · hpp"]
    AUTH["authenticate<br/>verify JWT → load session + user<br/>from DB in token's org"]
    GUARD["tenantGuard<br/>every org claim (path, query, body,<br/>headers) must equal real org"]
    RBAC["requirePerm<br/>role permissions read fresh from DB"]
    VAL["Zod strict validation"]
    H["Route handlers (no org ids)"]
    PLUG["Mongoose tenant plugin<br/>AsyncLocalStorage → org = X on every query"]
    SVC["Services: audit · notify · tokens · realtime"]
    IO["Socket.IO server<br/>auth handshake · server-assigned rooms"]
    SEC --> AUTH --> GUARD --> RBAC --> VAL --> H --> PLUG
    H --> SVC
    SVC --> IO
  end

  DB[(MongoDB)]
  FS[("Encrypted file store<br/>uploads/&lt;orgId&gt;/&lt;random&gt;<br/>AES-256-GCM, per-tenant key")]

  UI -- "HTTPS + Bearer JWT" --> SEC
  CK -. "POST /api/auth/refresh" .-> SEC
  WS -- "WebSocket + JWT" --> IO
  PLUG --> DB
  H --> FS
```

## 2. Defence in depth against cross-tenant access

```mermaid
sequenceDiagram
  autonumber
  participant A as Org-A user (tampered request)
  participant API as API
  participant DB as MongoDB
  A->>API: GET /api/orgs/<ORG_B>/employees  (Bearer token of Org A)
  API->>API: verify JWT signature / exp / iss / aud
  API->>DB: session + user lookup inside token's org (A)
  DB-->>API: session valid, user ∈ A
  API->>API: tenantGuard: path orgId (B) ≠ authenticated org (A)
  API->>DB: audit SECURITY_CROSS_TENANT_ATTEMPT (org A's log)
  API-->>A: 403 TENANT_MISMATCH
  API-->>API: notify A's admins via Socket.IO, count strike
  Note over API,DB: Even if layer 2 were bypassed, the tenant plugin<br/>rewrites every query to org = A, so B's rows are unreachable.
```

## 3. Token & session lifecycle

```mermaid
sequenceDiagram
  participant C as Client
  participant S as API
  participant DB as Session collection
  C->>S: POST /auth/login (orgSlug, email, password)
  S->>DB: create Session{refreshHash, expiresAt, absoluteExpiresAt}
  S-->>C: access JWT (15m, claims: sub, org, sid) + Set-Cookie rt=org.sid.secret
  C->>S: API call with Bearer JWT
  S->>DB: session not revoked? user active? role perms
  C->>S: POST /auth/refresh (cookie + X-Requested-With)
  S->>DB: compare hash, rotate (CAS), push old hash to prevHashes
  S-->>C: new JWT + new cookie
  Note over C,S: Replaying an old refresh token → reuse detected → session revoked, sockets dropped
  C->>S: POST /auth/logout → session.revokedAt set → access token dead immediately
```

## 4. Request pipeline (order matters)

1. `helmet`, CORS allow-list, global rate limit, JSON body limit (100 kb), cookie parser, `express-mongo-sanitize`, `hpp`
2. `/api/orgs/:orgId/*` → `authenticate` → `tenantGuard` → router
3. Router: `requirePerm(...)` → `validate(zodStrictSchema)` → handler wrapped in `h()` (re-enters tenant context from `req.auth.orgId`)
4. Mongoose plugin appends `org` to every operation; audit + notification + realtime emit
5. Central error handler (no stack traces, no driver internals)

## 5. Real-time design

- Handshake `auth.token` → same `loadAuth()` as HTTP (live session check).
- Server joins each socket to `org:<id>`, `org:<id>:user:<id>`, `sid:<id>` — there is no client-callable join.
- Events: `notification` (per user), `employee|project|finance|document:created|updated|deleted` (per org), `security:alert` (per org).
- Revoking a session calls `disconnectSockets` on `sid:<id>`; sockets also expire with their access token.

## 6. Technology choices

| Concern | Choice | Why |
|---|---|---|
| Tenancy model | Shared DB, `org` discriminator, plugin-enforced | Simple ops; isolation enforced centrally, can shard big tenants later |
| Tenant context | `AsyncLocalStorage` | Handlers can't forget it; fail closed when absent |
| Access token | HS256 JWT, 15 min, `sid` claim | Stateless verify + stateful revocation check |
| Refresh token | Opaque, hashed at rest, rotated, reuse-detected | Theft detection |
| File security | Magic-byte sniff, AES-256-GCM, HKDF per-org key | Cross-tenant ciphertext is useless |
| Validation | Zod `.strict()` | Blocks mass-assignment / operator injection |
