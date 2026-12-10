-- 38_legal_basis_clause.sql
-- The RoPA records, for an activity that does not rest on consent, which clause of DPDP Act s.7 it relies on and why.
-- Copied from the policy's purpose (legitimate_use_clause, legitimate_use_justification) when the RoPA is derived.
-- Empty for consent activities and for activities derived before this script; they fill in when the policy is next
-- published. Safe to re-run.

ALTER TABLE ropa_entries ADD COLUMN IF NOT EXISTS s7_clause VARCHAR(10);
ALTER TABLE ropa_entries ADD COLUMN IF NOT EXISTS basis_justification TEXT;
