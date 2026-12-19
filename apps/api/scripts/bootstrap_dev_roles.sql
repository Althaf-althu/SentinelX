-- SentinelX Stage 3C.3A — Local Development & Test PostgreSQL Role Bootstrap
--
-- WARNING: DEV / TEST ONLY.
-- Do NOT run this script in staging or production: it provisions the
-- test-only `sentinelx_rls_test` role with extra write grants on `memberships`.
--
-- Secret Hygiene:
--   Passwords are NEVER hardcoded here and must NOT be passed via CLI `-v` flags
--   (which expose secrets in shell history and `ps` listings). Supply them via
--   non-echoed shell prompts into environment variables and pass `-e` without `=value`:
--     `docker compose -f docker-compose.dev.yml exec -T \
--       -e SENTINELX_APP_DB_PASSWORD -e SENTINELX_TEST_WRITER_DB_PASSWORD \
--       postgres psql -U sentinelx -d sentinelx -v ON_ERROR_STOP=1 < apps/api/scripts/bootstrap_dev_roles.sql`
--
-- Re-running:
--   Safe to run before OR after `alembic upgrade head`. If run before initial
--   migrations create `public.memberships`, re-run once after migrating so
--   `sentinelx_rls_test` receives test-only `memberships` DML grants.

\set ECHO none
\set QUIET on

\getenv app_password SENTINELX_APP_DB_PASSWORD
\getenv test_writer_password SENTINELX_TEST_WRITER_DB_PASSWORD

BEGIN;

\o /dev/null
\if :{?app_password}
SELECT set_config('sentinelx.bootstrap_app_pw', :'app_password', true);
\else
SELECT set_config('sentinelx.bootstrap_app_pw', '', true);
\endif

\if :{?test_writer_password}
SELECT set_config('sentinelx.bootstrap_test_pw', :'test_writer_password', true);
\else
SELECT set_config('sentinelx.bootstrap_test_pw', '', true);
\endif
\o

DO $$
DECLARE
    v_app_pw text := nullif(current_setting('sentinelx.bootstrap_app_pw', true), '');
    v_test_pw text := nullif(current_setting('sentinelx.bootstrap_test_pw', true), '');
    v_db_name text := current_database();
    v_owner text := current_user;
    v_bad_role text;
BEGIN
    PERFORM set_config('sentinelx.bootstrap_app_pw', '', true);
    PERFORM set_config('sentinelx.bootstrap_test_pw', '', true);

    IF v_app_pw IS NULL OR v_test_pw IS NULL THEN
        RAISE EXCEPTION
            'SENTINELX_APP_DB_PASSWORD and SENTINELX_TEST_WRITER_DB_PASSWORD must be provided via environment variables';
    END IF;

    IF length(v_app_pw) < 12 OR length(v_test_pw) < 12 THEN
        RAISE EXCEPTION 'Bootstrap role passwords must be at least 12 characters';
    END IF;

    IF v_app_pw = v_test_pw THEN
        RAISE EXCEPTION 'sentinelx_app and sentinelx_rls_test must use distinct passwords';
    END IF;

    IF position('replace_with_' in lower(v_app_pw)) > 0
       OR position('local_dev_only' in lower(v_app_pw)) > 0
       OR position('replace_with_' in lower(v_test_pw)) > 0
       OR position('local_dev_only' in lower(v_test_pw)) > 0 THEN
        RAISE EXCEPTION 'Placeholder passwords are not permitted';
    END IF;

    IF v_owner IN ('sentinelx_runtime', 'sentinelx_app', 'sentinelx_rls_test') THEN
        RAISE EXCEPTION 'Bootstrap must run as the migration/owner role, not %', v_owner;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_runtime') THEN
        CREATE ROLE sentinelx_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE sentinelx_runtime WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_app') THEN
        EXECUTE format(
            'CREATE ROLE sentinelx_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT PASSWORD %L',
            v_app_pw
        );
    ELSE
        EXECUTE format(
            'ALTER ROLE sentinelx_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT PASSWORD %L',
            v_app_pw
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_rls_test') THEN
        EXECUTE format(
            'CREATE ROLE sentinelx_rls_test LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT PASSWORD %L',
            v_test_pw
        );
    ELSE
        EXECUTE format(
            'ALTER ROLE sentinelx_rls_test WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT PASSWORD %L',
            v_test_pw
        );
    END IF;

    IF pg_has_role('sentinelx_app', v_owner, 'MEMBER') THEN
        EXECUTE format('REVOKE %I FROM sentinelx_app', v_owner);
    END IF;
    IF pg_has_role('sentinelx_rls_test', v_owner, 'MEMBER') THEN
        EXECUTE format('REVOKE %I FROM sentinelx_rls_test', v_owner);
    END IF;

    GRANT sentinelx_runtime TO sentinelx_app;
    GRANT sentinelx_runtime TO sentinelx_rls_test;

    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO sentinelx_app, sentinelx_rls_test', v_db_name);
    GRANT USAGE ON SCHEMA public TO sentinelx_runtime;

    IF to_regclass('public.memberships') IS NOT NULL THEN
        GRANT INSERT, UPDATE, DELETE ON TABLE public.memberships TO sentinelx_rls_test;
    END IF;

    SELECT priv.rolname
    INTO v_bad_role
    FROM pg_roles AS priv
    WHERE (priv.rolsuper OR priv.rolbypassrls OR priv.rolcreatedb OR priv.rolcreaterole)
      AND (
          pg_has_role('sentinelx_runtime', priv.rolname, 'MEMBER')
          OR pg_has_role('sentinelx_app', priv.rolname, 'MEMBER')
          OR pg_has_role('sentinelx_rls_test', priv.rolname, 'MEMBER')
      )
    LIMIT 1;

    IF v_bad_role IS NOT NULL THEN
        RAISE EXCEPTION
            'Runtime/test roles must not directly or indirectly inherit privileged role %',
            v_bad_role;
    END IF;

    IF pg_has_role('sentinelx_app', v_owner, 'MEMBER')
       OR pg_has_role('sentinelx_rls_test', v_owner, 'MEMBER') THEN
        RAISE EXCEPTION 'Runtime/test roles must not inherit migration owner role %', v_owner;
    END IF;
END
$$;

COMMIT;
