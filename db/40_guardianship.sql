-- 40_guardianship.sql
-- A person with a disability who has a lawful guardian (DPDP Act s.9(1), Rules r.11). Recorded apart from age: these
-- persons are not children, so the s.9(3) block on tracking and targeted ads does not apply to them. No disability type
-- or medical detail is held. Safe to re-run.
--
--  guardianship_status     NULL (no guardian on record), PENDING, VERIFIED or ENDED
--  guardianship_ended_at   when it was last ended; consent a guardian gave before this no longer counts
--  relationship            PARENT (of a child) or LAWFUL_GUARDIAN (of a person with a disability)
--  appointing_authority    COURT, DESIGNATED_AUTHORITY or LOCAL_LEVEL_COMMITTEE

ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS guardianship_status VARCHAR(20);
ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS guardianship_valid_until DATE;
ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS guardianship_ended_at TIMESTAMP WITH TIME ZONE;

ALTER TABLE parental_verification_logs ADD COLUMN IF NOT EXISTS relationship VARCHAR(20) NOT NULL DEFAULT 'PARENT';
ALTER TABLE parental_verification_logs ADD COLUMN IF NOT EXISTS appointing_authority VARCHAR(30);
ALTER TABLE parental_verification_logs ADD COLUMN IF NOT EXISTS order_reference VARCHAR(255);
ALTER TABLE parental_verification_logs ADD COLUMN IF NOT EXISTS order_date DATE;
ALTER TABLE parental_verification_logs ADD COLUMN IF NOT EXISTS valid_until DATE;
