-- 49: an App can use purposes from several policies of its organisation.
--
--  app_policy_links   was one row per (App, audience). It is now one row per (App, policy).
--  app_purposes       now names the policy of each purpose, and follows the link by (App, policy).
--
-- Every existing row keeps its place, so nothing changes for an existing App. Safe to run again.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'app_purposes' AND column_name = 'policy_id') THEN
        RETURN;
    END IF;

    ALTER TABLE app_purposes ADD COLUMN policy_id VARCHAR(255);
    UPDATE app_purposes ap SET policy_id = l.policy_id
      FROM app_policy_links l WHERE l.app_id = ap.app_id AND l.audience = ap.audience;
    DELETE FROM app_purposes WHERE policy_id IS NULL;
    ALTER TABLE app_purposes ALTER COLUMN policy_id SET NOT NULL;

    ALTER TABLE app_purposes DROP CONSTRAINT IF EXISTS app_purposes_app_id_audience_fkey;
    ALTER TABLE app_policy_links DROP CONSTRAINT IF EXISTS app_policy_links_pkey;
    ALTER TABLE app_policy_links ADD PRIMARY KEY (app_id, policy_id);
    ALTER TABLE app_purposes ADD CONSTRAINT app_purposes_app_id_policy_id_fkey
        FOREIGN KEY (app_id, policy_id) REFERENCES app_policy_links (app_id, policy_id) ON DELETE CASCADE;
END $$;
