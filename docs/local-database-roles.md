# Local & Production PostgreSQL Role Separation

SentinelX separates **schema migration privileges** from **runtime application privileges** so PostgreSQL Row-Level Security (RLS) policies cannot be bypassed by runtime application connections (`NOSUPERUSER NOBYPASSRLS`, non-owner).

Roles are provisioned **outside Alembic** as an explicit infrastructure/bootstrap step before running migrations.

## Role Architecture

| Role | Attributes | Purpose |
|---|---|---|
| `sentinelx` (dev) / `<env>_migrator` (prod) | Table/schema owner | Runs Alembic migrations (`MIGRATION_DATABASE_URL`). Never mounted in runtime API pods. |
| `sentinelx_runtime` | `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` | Least-privilege group role receiving table/function grants from migrations. |
| `sentinelx_app` | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT` | Runtime API login role (`DATABASE_URL`). Member of `sentinelx_runtime` only; never inherits owner privileges. |
| `sentinelx_rls_test` *(dev/test only)* | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT` | Dev/test-only role for Stage 3C.3+ cross-tenant write RLS tests. **Never provision in staging or production.** |

## Local Development Role Bootstrap

Use `apps/api/scripts/bootstrap_dev_roles.sql`. **Never** pass passwords on the CLI (`-v app_password=...`), which exposes secrets in shell history and process listings (`ps`). Read passwords via a non-echoed shell prompt with an interrupt trap so terminal echo is restored even on `Ctrl+C`, and forward environment variables without inline values:

```bash
# 1. Read passwords without terminal echo (restore echo on INT/TERM/exit from prompt block)
trap 'stty echo' INT TERM
stty -echo
printf "sentinelx_app password (>=12 chars): "; read -r SENTINELX_APP_DB_PASSWORD; printf "\n"
printf "sentinelx_rls_test password (>=12 chars, distinct): "; read -r SENTINELX_TEST_WRITER_DB_PASSWORD; printf "\n"
stty echo
trap - INT TERM
export SENTINELX_APP_DB_PASSWORD SENTINELX_TEST_WRITER_DB_PASSWORD

# 2. Run the bootstrap script as the schema owner (`sentinelx`)
docker compose -f docker-compose.dev.yml exec -T \
  -e SENTINELX_APP_DB_PASSWORD \
  -e SENTINELX_TEST_WRITER_DB_PASSWORD \
  postgres psql -U sentinelx -d sentinelx -v ON_ERROR_STOP=1 \
  < apps/api/scripts/bootstrap_dev_roles.sql

# 3. Clear environment variables from the shell immediately
unset SENTINELX_APP_DB_PASSWORD SENTINELX_TEST_WRITER_DB_PASSWORD
```

If you run the bootstrap script before `alembic upgrade head` creates `memberships`, re-run it once after migrating so `sentinelx_rls_test` receives its test-only `memberships` DML grants.

### Security & Environment-Variable Limitations

This procedure reduces casual leakage (avoiding shell history and `ps` command-line arguments), **not** absolute secret isolation:

- **Process environment visibility:** While `SENTINELX_APP_DB_PASSWORD` and `SENTINELX_TEST_WRITER_DB_PASSWORD` are exported, they remain visible in the calling shell's environment and the container `psql` process environment (for example via `/proc/<pid>/environ` to same-user or root processes) until `unset` / process exit. Always run `unset` immediately after provisioning.
- **PostgreSQL statement logging:** `bootstrap_dev_roles.sql` disables `psql` echo (`\set ECHO none`), but PostgreSQL server-side statement logging (such as `log_statement = 'all'` or `'ddl'`) can record `set_config(...)` or `CREATE/ALTER ROLE ... PASSWORD` statements if enabled on the database server. Do not enable query/DDL statement logging during password provisioning.
- **Production distinction:** Staging and production should provision role credentials directly through managed secret-store / IAM workflows rather than interactive shell exports.

### Verify Local Roles (Read-Only)

```sql
SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolcanlogin
FROM pg_roles
WHERE rolname IN ('sentinelx', 'sentinelx_runtime', 'sentinelx_app', 'sentinelx_rls_test')
ORDER BY rolname;
```

Expected: `sentinelx_runtime`, `sentinelx_app`, and `sentinelx_rls_test` all have `rolsuper = false`, `rolbypassrls = false`, `rolcreaterole = false`, and `rolcreatedb = false`.

## Staging & Production Provisioning

1. Provision the migration owner role, `sentinelx_runtime` (`NOLOGIN`), and `sentinelx_app` (`LOGIN ... NOBYPASSRLS`) via infrastructure-as-code / DBA tooling using secret-manager credentials. Do **not** provision `sentinelx_rls_test`.
2. Verify `sentinelx_app` does not own tables and is not a member of the migration owner role.
3. Run Alembic migrations in CI/CD with `MIGRATION_DATABASE_URL` set to the migration owner role. (Alembic fails closed in `staging` and `production` if `MIGRATION_DATABASE_URL` is unset.)
4. Deploy API runtime containers with only `DATABASE_URL` set to `sentinelx_app`. (`MIGRATION_DATABASE_URL` remains optional for normal API startup and should not be present in runtime containers.)
