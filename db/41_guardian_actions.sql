-- 41_guardian_actions.sql
-- Which parent or guardian acted for a child or a person with a lawful guardian, on a withdrawal, erasure, grievance or
-- rights request. (For consent itself this is consent_records.verification_log_id.) The application names the
-- verification; who the guardian is comes from that row, so no personal id is held here. Safe to re-run.

CREATE TABLE IF NOT EXISTS guardian_actions (
    subject_id UUID PRIMARY KEY,          -- the consent record, grievance or rights request
    action VARCHAR(20) NOT NULL,          -- WITHDRAWAL, ERASURE, GRIEVANCE or RIGHTS_REQUEST
    verification_log_id UUID NOT NULL REFERENCES parental_verification_logs(id),
    acted_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);
