-- 31_app_purposes.sql
-- App types, web addresses and the purposes each App is linked to.
--
--  apps.app_type        website, mobile or other. Set by the Admin.
--  app_origins          the web addresses of a website App (exact https://host[:port]). Set by the Admin.
--  app_policy_links     the policy an App is linked to, per audience. A website App may have two (visitor, signed_in);
--                       any other App has one. The link names the policy ID, not a version. seen_purpose_ids is what the
--                       policy held when the DPO last saved the link, so that later additions can be flagged.
--  app_purposes         the purposes of that link. visitor_purpose_id (signed-in rows only) is the visitor purpose the DPO
--                       paired with it: the choice that is copied at sign-in.
--  consent_records.app_id  the App that wrote the record (empty for console, wallet and earlier records).
--  roles                the DPO gets apps:link. Existing Apps become type 'other' with no link and behave as before.
-- Safe to re-run.

ALTER TABLE apps ADD COLUMN IF NOT EXISTS app_type VARCHAR(20) NOT NULL DEFAULT 'other';

CREATE TABLE IF NOT EXISTS app_origins (
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    origin VARCHAR(300) NOT NULL,
    PRIMARY KEY (app_id, origin)
);

CREATE TABLE IF NOT EXISTS app_policy_links (
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    audience VARCHAR(20) NOT NULL CHECK (audience IN ('visitor', 'signed_in')),
    policy_id VARCHAR(255) NOT NULL,
    seen_purpose_ids JSONB NOT NULL DEFAULT '[]',
    linked_by VARCHAR(255) NOT NULL,
    linked_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (app_id, audience)
);

CREATE TABLE IF NOT EXISTS app_purposes (
    app_id UUID NOT NULL,
    audience VARCHAR(20) NOT NULL,
    purpose_id VARCHAR(255) NOT NULL,
    visitor_purpose_id VARCHAR(255),
    PRIMARY KEY (app_id, audience, purpose_id),
    FOREIGN KEY (app_id, audience) REFERENCES app_policy_links (app_id, audience) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_purposes_pair ON app_purposes (app_id, visitor_purpose_id) WHERE visitor_purpose_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_app_purposes_purpose ON app_purposes (purpose_id);

ALTER TABLE consent_records ADD COLUMN IF NOT EXISTS app_id UUID REFERENCES apps(id);

UPDATE roles SET permissions = array_append(permissions, 'apps:link'), last_updated_at = NOW()
 WHERE is_system AND upper(name) = 'DPO' AND NOT ('apps:link' = ANY (permissions));
