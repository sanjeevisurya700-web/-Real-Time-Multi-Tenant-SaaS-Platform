# Database design (MongoDB / Mongoose)

Shared-database multi-tenancy: **every collection except `organizations` carries an immutable, indexed `org` field**
that the Mongoose tenant plugin (`backend/src/models/plugins/tenant.js`) sets and enforces on every operation.

```mermaid
erDiagram
  ORGANIZATION ||--o{ ROLE : defines
  ORGANIZATION ||--o{ USER : has
  ROLE ||--o{ USER : "assigned to"
  USER ||--o{ SESSION : "logs in via"
  USER ||--o{ NOTIFICATION : receives
  USER ||--o{ AUDITLOG : "acts in"
  ORGANIZATION ||--o{ EMPLOYEE : owns
  ORGANIZATION ||--o{ PROJECT : owns
  PROJECT }o--o{ USER : "members"
  PROJECT ||--o{ FINANCIALRECORD : "optional link"
  ORGANIZATION ||--o{ FINANCIALRECORD : owns
  ORGANIZATION ||--o{ DOCUMENT : owns
  ROLE }o--o{ DOCUMENT : "allowedRoles"
  USER ||--o{ DOCUMENT : uploads

  ORGANIZATION { ObjectId _id PK; string name; string slug UK; string status }
  ROLE { ObjectId _id PK; ObjectId org FK; string name; string[] permissions; bool isSystem }
  USER { ObjectId _id PK; ObjectId org FK; string name; string email; string passwordHash; ObjectId role FK; string status; int failedLogins; date lockUntil }
  SESSION { ObjectId _id PK "= sid claim"; ObjectId org FK; ObjectId user FK; string refreshHash; string[] prevHashes; date expiresAt; date absoluteExpiresAt; date revokedAt; string revokedReason; string ip; string userAgent }
  EMPLOYEE { ObjectId _id PK; ObjectId org FK; string name; string email; string department; string position; string status; date hireDate; number salary; string[] skills }
  PROJECT { ObjectId _id PK; ObjectId org FK; string name; string status; ObjectId owner FK; ObjectId[] members; number budget; date startDate; date endDate; string[] tags }
  FINANCIALRECORD { ObjectId _id PK; ObjectId org FK; string type; string category; number amount; string currency; date date; string status; ObjectId project FK; ObjectId createdBy; ObjectId decidedBy }
  DOCUMENT { ObjectId _id PK; ObjectId org FK; string title; string originalName; string storedName; string mime; number size; string sha256; string visibility; ObjectId[] allowedRoles; ObjectId uploadedBy FK }
  NOTIFICATION { ObjectId _id PK; ObjectId org FK; ObjectId user FK; string type; string title; string message; date readAt }
  AUDITLOG { ObjectId _id PK; ObjectId org FK; string action; string status; ObjectId actor; string actorEmail; string resource; string resourceId; string ip; mixed meta; date createdAt }
```

## Indexes

| Collection | Index | Purpose |
|---|---|---|
| all tenant collections | `{ org: 1 }` | tenant scoping on every query |
| `organizations` | `{ slug: 1 }` unique | login by org slug |
| `roles` | `{ org, name }` unique | role names unique per org (same name allowed in other orgs) |
| `users` | `{ org, email }` unique | same email may exist in different orgs |
| `employees` | `{ org, email }` unique; `{ org, department, status }` | duplicates; filtering |
| `projects` | `{ org, status }` | filtering |
| `financialrecords` | `{ org, type, status, date: -1 }` | listing / summary |
| `sessions` | `{ user }` | session list / revoke-all |
| `notifications` | `{ user }` | inbox |
| `auditlogs` | `{ org, createdAt: -1 }`, `{ action }` | timeline & filters |

## Integrity rules (enforced in code)

- `org` is `immutable`, stamped from the verified token context, and any filter/update value for it is overwritten.
- Cross-references (project members/owner, finance → project, document → project/roles, user → role) are resolved
  **through tenant-scoped queries**, so an id from another org is "not found".
- `auditlogs` reject `update*`/`delete*`/`replace*` (append-only).
- Secrets: `passwordHash` is `select: false`; refresh tokens stored only as SHA-256 hashes; document bytes live on disk
  encrypted (`uploads/<orgId>/<32-hex>`), with only metadata in MongoDB.
- Default roles seeded per org: **Admin** (`*`), **Manager**, **Finance**, **Employee**; custom roles per org.

## Permission catalogue (`backend/src/permissions.js`)

`employees:{read,write,delete,salary}` · `projects:{read,write,delete}` · `finance:{read,write,delete,approve}` ·
`documents:{read,write,delete}` · `users:{read,write}` · `roles:manage` · `audit:read` · `sessions:manage`
