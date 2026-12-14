-- 47_row_level_security.sql
-- Organisation separation in the database. Every table holding an organisation's data gets a row-level security policy,
-- so a query that forgets to filter by organisation still returns only that organisation's rows.
-- The application sets tsi.org on each connection: an organisation's id, '*' for all, or nothing (no rows).
-- The policies bind the application's own account (tsi_app, scripts/app-account.sql). The owner of the tables, used for
-- migrations, backups and key rotation, is not subject to them. An application that connects as the owner is not either.
-- Deploy this version of the application with this script: an older one, connecting as tsi_app, would see no rows.
-- Safe to run again. To switch the policies off: scripts/rls-off.sql.

BEGIN;

CREATE OR REPLACE FUNCTION tsi_org_all() RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT current_setting('tsi.org', true) IS NOT DISTINCT FROM '*' $$;

CREATE OR REPLACE FUNCTION tsi_org() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT CASE WHEN current_setting('tsi.org', true) ~ '^[0-9a-fA-F-]{36}$' THEN current_setting('tsi.org', true)::uuid END $$;

-- (SELECT ...) makes each function run once for the query, not once for each row.

-- Tables that name their organisation. Rows with none (platform operators, platform notifications, platform audit
-- entries) are seen only with '*'.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'api_keys', 'apps', 'audit_logs', 'audit_outbox', 'breach_incidents', 'consent_policies', 'consent_records',
        'consent_validations', 'data_principal', 'evidence_certificates', 'grievance_attachments', 'grievances', 'jobs',
        'legal_holds', 'nominations', 'notification_message_templates', 'notifications', 'operators',
        'parental_verification_logs', 'personas', 'purge_requests', 'purpose_states', 'record_checks',
        'retention_backfill', 'retention_reviews', 'rights_app_config', 'rights_requests', 'ropa_entries',
        'webhook_configs', 'webhook_deliveries']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tsi_org_rows ON %I', t);
        EXECUTE format('CREATE POLICY tsi_org_rows ON %I USING ((SELECT tsi_org_all()) OR fiduciary_id = (SELECT tsi_org()))', t);
    END LOOP;
END $$;

-- The organisations themselves.
ALTER TABLE fiduciaries ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tsi_org_rows ON fiduciaries;
CREATE POLICY tsi_org_rows ON fiduciaries USING ((SELECT tsi_org_all()) OR id = (SELECT tsi_org()));

-- Built-in roles belong to no organisation: everyone reads them, only '*' changes them.
ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tsi_org_rows ON roles;
DROP POLICY IF EXISTS tsi_org_builtin ON roles;
CREATE POLICY tsi_org_rows ON roles USING ((SELECT tsi_org_all()) OR fiduciary_id = (SELECT tsi_org()));
CREATE POLICY tsi_org_builtin ON roles FOR SELECT USING (fiduciary_id IS NULL);

-- Child tables follow their parent: the parent's own policy applies inside these lookups.
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('app_origins', 'apps', 'app_id'),
        ('app_policy_links', 'apps', 'app_id'),
        ('app_purposes', 'apps', 'app_id'),
        ('widget_requests', 'apps', 'app_id'),
        ('widget_settings', 'apps', 'app_id'),
        ('breach_affected_principals', 'breach_incidents', 'breach_id'),
        ('guardian_actions', 'parental_verification_logs', 'verification_log_id'),
        ('ropa_history', 'ropa_entries', 'ropa_entry_id')) v(child, parent, col)
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.child);
        EXECUTE format('DROP POLICY IF EXISTS tsi_org_rows ON %I', r.child);
        EXECUTE format('CREATE POLICY tsi_org_rows ON %I USING ((SELECT tsi_org_all()) OR EXISTS (SELECT 1 FROM %I p WHERE p.id = %I.%I))',
                       r.child, r.parent, r.child, r.col);
    END LOOP;
END $$;

-- No policy, because they hold nothing of any one organisation: audit_chain_verifications, audit_checkpoints,
-- job_schedule_state, record_check_start, retention_baseline, revoked_tokens.

COMMIT;
