-- 33_widget.sql
-- The hosted consent widget: its settings per website App, and anonymous visitors.
--
--  widget_settings      one row per App: whether the widget is active, the audiences it serves, branding, labels the
--                       DPO filled in, cookies to clear per purpose, anonymous retention and the DPO's declaration
--                       that the website is not directed at children.
--  widget_requests      results of recent widget saves by request_id, so that a retried call is safe. Short-lived.
--  consent_records      origin (the web address a widget record came from) and source_record_id (the visitor record a
--                       signed-in record was copied from).
--  data_principal       principal_type ACCOUNT or ANONYMOUS (a website visitor the CMS named itself),
--                       visitor_closed_at (choices copied to a user; the visitor token is then refused) and last_seen_at.
--  roles                widget:read for DPO and OPERATOR, widget:write for DPO.
-- Safe to re-run.

CREATE TABLE IF NOT EXISTS widget_settings (
    app_id UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'INACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE')),
    audiences JSONB NOT NULL DEFAULT '["visitor"]',
    branding JSONB NOT NULL DEFAULT '{}',
    labels JSONB NOT NULL DEFAULT '{}',
    cleanup JSONB NOT NULL DEFAULT '{}',
    anonymous_retention_days INTEGER CHECK (anonymous_retention_days >= 365),
    declared_not_for_children_by VARCHAR(255),
    declared_not_for_children_at TIMESTAMP WITH TIME ZONE,
    updated_by VARCHAR(255) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS widget_requests (
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    request_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    body_hash VARCHAR(64) NOT NULL,
    first_call BOOLEAN NOT NULL,
    status INTEGER,
    result JSONB,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (app_id, request_id)
);
CREATE INDEX IF NOT EXISTS idx_widget_requests_age ON widget_requests (app_id, created_at);

ALTER TABLE consent_records ADD COLUMN IF NOT EXISTS origin VARCHAR(300);
ALTER TABLE consent_records ADD COLUMN IF NOT EXISTS source_record_id UUID;

ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS principal_type VARCHAR(20) NOT NULL DEFAULT 'ACCOUNT';
ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS visitor_closed_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMP WITH TIME ZONE;

UPDATE roles SET permissions = array_append(permissions, 'widget:read'), last_updated_at = NOW()
 WHERE is_system AND upper(name) IN ('DPO', 'OPERATOR') AND NOT ('widget:read' = ANY (permissions));
UPDATE roles SET permissions = array_append(permissions, 'widget:write'), last_updated_at = NOW()
 WHERE is_system AND upper(name) = 'DPO' AND NOT ('widget:write' = ANY (permissions));
