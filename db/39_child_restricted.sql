-- 39_child_restricted.sql
-- The RoPA records whether an activity involves tracking, behavioural monitoring or targeted advertising, which may
-- not be done to a child (DPDP Act s.9(3)). Copied from the policy's purpose ("child_restricted") when the RoPA is
-- derived. False for activities derived before this script; set when the policy is next published. Safe to re-run.

ALTER TABLE ropa_entries ADD COLUMN IF NOT EXISTS child_restricted BOOLEAN NOT NULL DEFAULT FALSE;
