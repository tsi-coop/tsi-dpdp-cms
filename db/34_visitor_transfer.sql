-- 34_visitor_transfer.sql
-- Signing in on a website: a visitor's choices are copied to the user.
--
--  data_principal.transferred_to_user_id  on a visitor: the user its choices were copied to. The visitor is then closed
--                                         (visitor_closed_at) and may only be copied to that same user again.
-- Safe to re-run.

ALTER TABLE data_principal ADD COLUMN IF NOT EXISTS transferred_to_user_id VARCHAR(255);
