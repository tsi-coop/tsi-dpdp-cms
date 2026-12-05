-- 32_ask_again.sql
-- "Ask everyone again" for a new policy version.
--
--  ask_everyone_again / ask_again_reason   chosen by the DPO when submitting the version, for a material change the CMS
--                       cannot detect from the purposes, such as a new processor.
--  went_live_at         when the version became active. Versions that went live before this script have no value, which
--                       counts as earlier than any version that asks again.
-- Safe to re-run.

ALTER TABLE consent_policies ADD COLUMN IF NOT EXISTS ask_everyone_again BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE consent_policies ADD COLUMN IF NOT EXISTS ask_again_reason VARCHAR(500);
ALTER TABLE consent_policies ADD COLUMN IF NOT EXISTS went_live_at TIMESTAMP WITH TIME ZONE;
