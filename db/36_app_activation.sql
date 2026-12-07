-- ============================================================================
-- 36: the DPO activates every App before it can use the CMS.
--
--  apps.dpo_activation     NOT_ACTIVATED (a new App), ACTIVE or DEACTIVATED. The Admin's apps.status is separate.
--  apps.dpo_reviewed_at    when the DPO activated it. Empty for Apps that were already connected at the upgrade.
--
--  Existing Apps with an API key in use or an active widget become ACTIVE, not reviewed, so that nothing live stops.
--  The others become NOT_ACTIVATED. Safe to run again.
-- ============================================================================

ALTER TABLE apps ADD COLUMN IF NOT EXISTS dpo_activation VARCHAR(20);
ALTER TABLE apps ADD COLUMN IF NOT EXISTS dpo_activation_by VARCHAR(255);
ALTER TABLE apps ADD COLUMN IF NOT EXISTS dpo_activation_at TIMESTAMPTZ;
ALTER TABLE apps ADD COLUMN IF NOT EXISTS dpo_reviewed_at TIMESTAMPTZ;

UPDATE apps a
   SET dpo_activation = CASE WHEN EXISTS (SELECT 1 FROM api_keys k WHERE k.app_id = a.id AND k.status = 'ACTIVE')
                               OR EXISTS (SELECT 1 FROM widget_settings w WHERE w.app_id = a.id AND w.status = 'ACTIVE')
                             THEN 'ACTIVE' ELSE 'NOT_ACTIVATED' END
 WHERE dpo_activation IS NULL;

-- A website whose widget the DPO has already published has had its review.
UPDATE apps a SET dpo_reviewed_at = NOW()
 WHERE dpo_activation = 'ACTIVE' AND dpo_reviewed_at IS NULL
   AND EXISTS (SELECT 1 FROM widget_settings w WHERE w.app_id = a.id AND w.status = 'ACTIVE');

ALTER TABLE apps ALTER COLUMN dpo_activation SET DEFAULT 'NOT_ACTIVATED';
ALTER TABLE apps ALTER COLUMN dpo_activation SET NOT NULL;
