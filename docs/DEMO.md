# Live demonstration script (≈10 minutes)

**Setup (before the audience arrives)**
```bash
cd backend && npm run dev          # seeds Acme + Globex (needs MongoDB, see README)
cd frontend && npm run dev         # http://localhost:5173
```
Open two browser windows (one normal, one private): Window 1 = **Acme** (`acme` / `alice@acme.test`),
Window 2 = **Globex** (`globex` / `gina@globex.test`). Password `Passw0rd!Demo1`.

## Act 1 — Product tour (3 min)
1. Employees: search "ann", filter department, sort, paginate. Create one → in Window 1 the dashboard counter updates live.
2. Finance: sign in as `finance@acme.test`, add an expense; as Alice approve it → finance user gets a live toast + bell notification. Show you can't approve your own.
3. Documents: upload a PDF as *restricted → Finance*; log in as `staff@acme.test` → not listed, download is `403`.
4. Team & roles: create a custom role, assign it, show permissions change instantly.

## Act 2 — The critical attack (4 min)
1. In Window 1 → **Security → Security lab**. The page shows Globex's org id.
2. Click **"Change org id in URL"** → `🛡 BLOCKED 403 TENANT_MISMATCH`. Explain: the UI would never send this; we are acting as a hand-edited client.
3. Click through: query `?orgId=`, `X-Org-Id` header, body `{"org": …}`, `{"$ne": null}`, IDOR with Globex's employee id (404), NoSQL filter (400).
4. Use the **custom request** box: edit the org id in the URL by hand; send; blocked.
5. Bell/toast pops for Alice: *"Cross-tenant access attempt blocked"*. Open **Audit log → "Cross-tenant attempts"** → entries with the attempted values, IP, status `denied`.
6. Window 2 (Globex): audit log and data are untouched; Globex sees nothing about Acme.
7. Same from the terminal with the `curl` commands in the README (shows it is not a frontend feature).
8. Keep clicking: after 5 attempts the session is revoked automatically → next click returns 401 and the UI signs out.

## Act 3 — Sessions & hardening (3 min)
1. Security page: two devices (second browser) → revoke one; that browser is kicked immediately (token + websocket).
2. Replay a refresh token (devtools → copy cookie before refresh) → reuse detected, session killed, audit entry `REFRESH_TOKEN_REUSE_DETECTED`.
3. Hammer `/api/auth/login` with a wrong password → `429 RATE_LIMITED`, and `5×` bad password → account lock.
4. Show `npm test` output (or `TEST_REPORT.md`).

## Fallback if the database isn't available
Walk through `docs/ARCHITECTURE.md` diagrams and `backend/test/tenant-isolation.test.js`, which encodes every attack as an assertion.
