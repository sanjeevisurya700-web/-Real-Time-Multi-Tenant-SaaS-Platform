# API documentation

Base URL: `http://localhost:4000`. JSON everywhere except uploads (`multipart/form-data`) and downloads (binary).

**Auth header** for every `/api/orgs/...` and the authenticated `/api/auth/*` routes: `Authorization: Bearer <accessToken>`.
**Tenant rule:** the `:orgId` in the path must be *your* organization (from the token). Any other value — or any org id
in query/body/headers that differs — returns `403 TENANT_MISMATCH`.

**Errors** are `{ "error": CODE, "message": "...", "details"?: [...] }`.

| Status | Codes |
|---|---|
| 400 | `VALIDATION_ERROR`, `BAD_ID`, `BAD_REQUEST`, `BAD_JSON` |
| 401 | `UNAUTHORIZED` (missing/invalid/expired token, revoked session) |
| 403 | `TENANT_MISMATCH`, `MISSING_PERMISSION`, `PRIVILEGE_ESCALATION`, `SEPARATION_OF_DUTIES`, `CSRF`, `FORBIDDEN` |
| 404 | `NOT_FOUND` (also returned for records of other tenants) |
| 409 | `CONFLICT`, `DUPLICATE` |
| 413 / 415 | `PAYLOAD_TOO_LARGE`, `LIMIT_FILE_SIZE` / `UNSUPPORTED_TYPE`, `CONTENT_MISMATCH` |
| 429 | `RATE_LIMITED` |

## Authentication — `/api/auth`

| Method & path | Body | Notes |
|---|---|---|
| `POST /register` | `{orgName, name, email, password}` | Creates org + default roles + Admin. Password ≥10 chars, upper, lower, digit. Returns `{accessToken, user, org, role, permissions}` and sets `rt` cookie. Rate-limited. |
| `POST /login` | `{orgSlug, email, password}` | Generic `401 Invalid credentials` for every failure. 5 failures ⇒ 15-min lock. Rate-limited. |
| `POST /refresh` | – (cookie `rt`) + header `X-Requested-With` | Rotates refresh token; reuse ⇒ session revoked. |
| `POST /logout` | – (cookie) + `X-Requested-With` | Revokes the session. |
| `POST /logout-all` | – | Revokes all of the caller's sessions. |
| `GET /me` | – | Current user, org, role, permissions. |
| `GET /sessions` | – | Caller's active sessions (`current` flag). |
| `DELETE /sessions/:id` | – | Revoke one of your own sessions. |
| `POST /change-password` | `{currentPassword, newPassword}` | Revokes all other sessions. |

## Common list query (all list endpoints)

`?q=<text>` search · typed filters (below) · `sort=<whitelisted field>&order=asc|desc` · `page=1&limit=20` (max 100).
Response: `{ "data": [...], "meta": { "total", "page", "limit", "totalPages", "hasNext" } }`.
Non-string/array/operator values (`?status[$ne]=x`) ⇒ `400`.

## Resources — `/api/orgs/:orgId/...`

### Employees `/employees` — perms `employees:read|write|delete` (`employees:salary` for salary)
Filters: `department`, `status` (active/on_leave/terminated), `hiredAfter`, `hiredBefore`, `minSalary`, `maxSalary`, `skill`.
Sort: `name, department, position, hireDate, salary, createdAt`. Search: name, email, position, department, skills.
`POST` `{name,email,department,position,phone?,status?,hireDate?,salary?,skills?}` · `GET /:id` · `PATCH /:id` · `DELETE /:id`.
Unknown fields (e.g. `org`, `createdBy`) ⇒ 400. `salary` is omitted from responses without `employees:salary`.

### Projects `/projects` — `projects:read|write|delete`
Filters: `status`, `owner`, `tag`, `minBudget`, `maxBudget`. Body: `{name, description?, status?, owner?, members?[], budget?, startDate?, endDate?, tags?}`.
Referenced users must belong to your org.

### Finance `/finance` — `finance:read|write|delete|approve`
Filters: `type`, `status`, `category`, `project`, `minAmount`, `maxAmount`, `from`, `to`. Body: `{type, category, amount, description?, currency?, date?, project?}`.
`GET /summary` → `{income, expense, net, counts}` (approved only) · `POST /:id/approve` · `POST /:id/reject`
(cannot decide your own record; decided records are immutable).

### Documents `/documents` — `documents:read|write|delete`
- `POST /` multipart: `file` (≤5 MB; pdf, png, jpg, docx, xlsx, txt, csv; magic bytes verified), `visibility` = `org|restricted|private`, `allowedRoles` (comma-separated role ids), `title?`, `project?`.
- `GET /` filters: `visibility, mime, project, uploadedBy`; only documents the caller may see are listed.
- `GET /:id/download` → decrypted bytes, `Content-Disposition: attachment`, `nosniff`.
- `PATCH /:id` `{title?, visibility?, allowedRoles?}` (uploader/admin) · `DELETE /:id`.

### Users `/users` — `users:read|write`, `sessions:manage`
`GET /` (filters `role`, `status`) · `POST /` `{name,email,password,roleId}` · `PATCH /:id` `{name?,roleId?,status?}` ·
`DELETE /:id` · `POST /:id/revoke-sessions`. You cannot assign a role stronger than your own, modify yourself, or remove the last admin.

### Roles `/roles` — `users:read` (list) / `roles:manage`
`GET /` → `{data, catalog}` · `POST /` `{name, description?, permissions[]}` · `PATCH /:id` · `DELETE /:id` (system roles protected).

### Audit logs `/audit-logs` — `audit:read`
Filters: `action`, `status` (success/denied/failure), `actor`, `resource`, `from`, `to`; search over action/actor/resource.
Notable actions: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `REFRESH_TOKEN_REUSE_DETECTED`, `SECURITY_CROSS_TENANT_ATTEMPT`,
`SESSION_AUTO_REVOKED`, `PERMISSION_DENIED`, `EMPLOYEE_*`, `PROJECT_*`, `FINANCE_*`, `DOCUMENT_*`, `USER_*`, `ROLE_*`, `PASSWORD_CHANGED`.

### Notifications `/notifications` (own only)
`GET /` (`?unread=true`) → `{data, unread, meta}` · `POST /:id/read` · `POST /read-all`.

### Dashboard `/dashboard`
Counts limited to the resources the caller may read.

## Socket.IO

Connect with `io(url, { auth: { token: <accessToken> } })`. Server → client events:
`ready {orgId, unread}`, `notification {…}`, `employee|project|finance|document:created|updated|deleted {id, by}`, `security:alert {kind, by, at}`.
Clients cannot join rooms; revoked sessions are disconnected.

## Demo-only (`DEMO_MODE=true`, never in production)
`GET /api/demo/victim` → another org's id / an employee id, used by the Security Lab page.
