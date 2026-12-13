-- 42_consent_records_append_only.sql
-- Consent records are evidence (s.6(10)), so the database refuses to change or delete them. Safe to re-run.
--
-- Always allowed: adding a record, and marking one inactive (it cannot be made active again).
-- Allowed only in a transaction that has said so with  SET LOCAL tsi.consent_change = 'on';  as the CMS does when it
-- links a visitor to an account, brings an expiry date forward and deletes an expired visitor's records.
-- A later migration or manual correction that changes old records must say so too.
--
-- This guards against mistakes. The account that owns the table can still switch it on or drop the trigger.

CREATE OR REPLACE FUNCTION tsi_consent_protect() RETURNS trigger AS $$
DECLARE
    kept consent_records;  -- the new row with the two columns that may change put back
BEGIN
    IF TG_OP <> 'TRUNCATE' THEN
        IF current_setting('tsi.consent_change', true) = 'on' THEN
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END IF;
        IF TG_OP = 'UPDATE' THEN
            kept := NEW;
            kept.is_active_consent := OLD.is_active_consent;
            kept.last_updated_at := OLD.last_updated_at;
            -- Compares every column, including ones added later.
            IF kept IS NOT DISTINCT FROM OLD AND (NEW.is_active_consent = OLD.is_active_consent OR NOT NEW.is_active_consent) THEN
                RETURN NEW;
            END IF;
        END IF;
    END IF;
    RAISE EXCEPTION '% is append-only: % not permitted', TG_TABLE_NAME, TG_OP;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_consent_no_change ON consent_records;
CREATE TRIGGER trg_consent_no_change BEFORE UPDATE OR DELETE ON consent_records
    FOR EACH ROW EXECUTE FUNCTION tsi_consent_protect();
DROP TRIGGER IF EXISTS trg_consent_no_truncate ON consent_records;
CREATE TRIGGER trg_consent_no_truncate BEFORE TRUNCATE ON consent_records
    FOR EACH STATEMENT EXECUTE FUNCTION tsi_consent_protect();
