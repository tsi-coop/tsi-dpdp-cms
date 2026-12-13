-- 44_record_checks.sql
-- A nightly job compares each active consent record with its audit entry. Needs db/01. Safe to re-run.
--
--  record_check_start  when checking began: a record older than this with no linked entry is "not checked"
--  record_checks       the latest result for each organisation; problems is a list of {record, user_id, finding, at}

CREATE TABLE IF NOT EXISTS record_check_start (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    since TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS record_checks (
    fiduciary_id UUID PRIMARY KEY REFERENCES fiduciaries(id) ON DELETE CASCADE,
    checked_at TIMESTAMP WITH TIME ZONE NOT NULL,
    matched INT NOT NULL,
    not_checked INT NOT NULL,
    no_entry INT NOT NULL,
    differs INT NOT NULL,
    problems JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_consent_record ON audit_logs ((substring(context_details from '"consent_record_id":"([0-9a-f-]{36})"')))
    WHERE audit_action IN ('CONSENT_GIVEN', 'CONSENT_WITHDRAWN', 'ERASURE_REQUEST');
