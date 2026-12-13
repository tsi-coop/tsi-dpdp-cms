-- app-account.sql (production)
-- Creates the account the running application connects with. It reads and writes data. It cannot create, change or drop
-- tables or triggers, and cannot alter the audit log. Migrations keep running as the owner account.
-- Run as a Postgres admin, connected to the CMS database, after the schema is loaded. Safe to run again, and needed
-- again after a restore.
--   psql ... -v app_password='<password>' -v owner=tsi_admin -f scripts/app-account.sql
-- app_user defaults to tsi_app. Without app_password, an existing account keeps its password.

\set ON_ERROR_STOP on
\if :{?app_user}
\else
  \set app_user tsi_app
\endif
\if :{?owner}
\else
  \set owner tsi_admin
\endif

SELECT format('CREATE ROLE %I LOGIN', :'app_user') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec

-- Refuse an account that could do everything anyway.
SELECT rolsuper OR pg_has_role(rolname, :'owner', 'member') AS unsafe FROM pg_roles WHERE rolname = :'app_user' \gset
\if :unsafe
  DO $$ BEGIN RAISE EXCEPTION 'The application account must not be a superuser, the owner, or a member of the owner.'; END $$;
\endif

\if :{?app_password}
  ALTER ROLE :"app_user" WITH LOGIN PASSWORD :'app_password';
\endif

BEGIN;
-- Before Postgres 15 anyone could create tables in public.
GRANT USAGE, CREATE ON SCHEMA public TO :"owner";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'app_user') \gexec
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";
-- Tables added by later migrations.
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
-- Evidence that is only ever added to.
REVOKE UPDATE, DELETE ON audit_logs, audit_chain_verifications, audit_checkpoints FROM :"app_user";
COMMIT;
