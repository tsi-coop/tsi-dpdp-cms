-- 37_widget_integrations.sql
-- Optional integrations of the hosted widget, per website App. The first is Google Consent Mode (for Google Tag Manager
-- and Google tags): which Google consent types each purpose of the notice controls. Empty until a DPO sets it up, so
-- nothing changes for an existing widget.
--   {"google_consent_mode": {"enabled": true, "map": {"<purpose id>": ["analytics_storage", ...]}}}
-- A purpose mapped to an empty list is a deliberate "no Google signal".
-- Safe to re-run.

ALTER TABLE widget_settings ADD COLUMN IF NOT EXISTS integrations JSONB NOT NULL DEFAULT '{}';
