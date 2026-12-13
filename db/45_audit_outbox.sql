-- 45_audit_outbox.sql
-- The audit entry for a consent given, withdrawn or erasure is saved here in the same transaction as the record, and
-- moved into audit_logs by the next flush, so a crash cannot lose it. Apply this BEFORE deploying the version that uses
-- it. Safe to re-run.

CREATE TABLE IF NOT EXISTS audit_outbox (
    id BIGSERIAL PRIMARY KEY,
    fiduciary_id UUID NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    service_type VARCHAR(100),
    service_id UUID,
    audit_action VARCHAR(100) NOT NULL,
    context_details TEXT,
    event_time TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_outbox_time ON audit_outbox (event_time, id);
