# ADR-001: Transaction-Scoped Tenant Context, Connection Pooling, and Future RLS

**Status:** Proposed / Pre-RLS Foundation (Sprint 1 Milestone 2)  
**Scope:** `apps/api` PostgreSQL session lifecycle and future PostgreSQL Row-Level Security (RLS)

## Context

SentinelX requires strict server-side tenant isolation backed by PostgreSQL Row-Level Security (RLS) as defense in depth (`ARCHITECTURE.md` §5, `DATABASE_SCHEMA.md` §5). In Milestone 2, we introduce the core identity tables (`tenants`, `users`, `memberships`, `audit_logs`) without enabling RLS yet.

When RLS is introduced in a subsequent milestone, SQLAlchemy's connection pool reuses physical database connections across different HTTP requests and different customer tenants.

## Risks of Naive Session-Level Tenant Context

1. **Cross-tenant leakage via connection pooling**: Using session-scoped `SET app.current_tenant_id = '...'` leaves the tenant variable set when the connection returns to the pool, risking cross-tenant reads/writes if a subsequent request misses initialization or runs without resetting.
2. **Role privilege bypass**: If the runtime application connects as the database superuser or table owner (`BYPASSRLS`), PostgreSQL silently ignores RLS policies.
3. **Pre-tenant authentication flows**: Login (`users` lookup by email) and tenant discovery (`memberships` lookup for an authenticated `user_id`) execute *before* an active `tenant_id` is selected. Naive `tenant_id = current_setting(...)` policies on `users` or `memberships` would break authentication or force overly broad bypasses.

## Decision & Required Implementation Pattern (for RLS Milestone)

1. **Transaction-scoped context only (`SET LOCAL`)**:
   - Every tenant-scoped request must start an explicit database transaction and run `SET LOCAL app.current_tenant_id = :tenant_id` (or `set_config('app.current_tenant_id', :tenant_id, true)`).
   - `SET LOCAL` automatically resets when the transaction commits or rolls back before returning the connection to SQLAlchemy's pool.
   - Fail closed: RLS policies should use `current_setting('app.current_tenant_id', true)::uuid` and evaluate to `false` when unset or empty.
2. **Separate migration and runtime DB roles**:
   - **Migration role**: owns tables and runs Alembic migrations.
   - **Runtime application role**: `NOSUPERUSER NOBYPASSRLS`, granted least-privilege DML only (with `audit_logs` restricted to `SELECT` and `INSERT`, no `UPDATE`/`DELETE`).
3. **Platform admin & MSSP isolation**:
   - `users.is_platform_admin` is strictly a platform-level privilege.
   - MSSP staff and platform admins must still have explicit `memberships` rows for any customer tenant whose tenant-scoped data they access.
4. **Pre-tenant auth context**:
   - Pre-tenant auth queries (`users`, `memberships`) should either use a narrow `SECURITY DEFINER` lookup function or a session variable `app.current_user_id` set via `SET LOCAL` so a user can only enumerate their own active memberships.

## Audit Log Immutability Boundaries

1. **Application-layer restriction is necessary but not sufficient**:
   - `AuditLogRepository` intentionally exposes only `append` and scoped `list_*` read methods (no update or delete helpers).
   - However, application repository conventions alone do **not** guarantee database immutability: raw SQLAlchemy sessions, ad-hoc SQL queries, or compromised credentials using a privileged role could still modify or delete rows.
2. **Future PostgreSQL runtime-role enforcement**:
   - When the split `NOSUPERUSER NOBYPASSRLS` runtime role is introduced, grant only `SELECT` and `INSERT` on `audit_logs` to the runtime role (explicitly omitting `UPDATE`, `DELETE`, and `TRUNCATE`).
3. **Possible database-level enforcement (deferred)**:
   - A `BEFORE UPDATE OR DELETE` trigger on `audit_logs` can reject row mutations even for higher-privileged connections (with explicit, audited exception paths only if legal/contractual retention deletion in `DATABASE_SCHEMA.md` §6 requires controlled purging).
   - Do not claim cryptographic or WORM/immutable storage unless dedicated external append-only/object-lock storage is implemented.
