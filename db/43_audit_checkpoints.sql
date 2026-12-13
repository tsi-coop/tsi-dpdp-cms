-- 43_audit_checkpoints.sql
-- Each day the CMS notes where the audit chain stood: the last entry number and its hash. A log rebuilt afterwards no
-- longer matches. The proof against someone with database access is a copy kept outside the CMS (the DPO downloads the
-- list). The chain is one for the whole installation, so there is no fiduciary here. Needs db/18. Safe to re-run.

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    day DATE PRIMARY KEY,
    taken_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    last_seq BIGINT NOT NULL,
    log_hash TEXT NOT NULL
);

DROP TRIGGER IF EXISTS trg_audit_checkpoints_immutable ON audit_checkpoints;
CREATE TRIGGER trg_audit_checkpoints_immutable BEFORE UPDATE OR DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION tsi_audit_immutable();
DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_truncate ON audit_checkpoints;
CREATE TRIGGER trg_audit_checkpoints_no_truncate BEFORE TRUNCATE ON audit_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION tsi_audit_immutable();
