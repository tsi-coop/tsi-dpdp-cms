-- rls-off.sql
-- Switches off the row-level security of db/47, for every table. The application then keeps organisations apart by its
-- own checks only, as before v0.7. Run as the owner account; it takes effect at once. To switch it on again, run
-- db/47_row_level_security.sql.
--   psql ... -f scripts/rls-off.sql

\set ON_ERROR_STOP on
DO $$
DECLARE t text;
BEGIN
    FOR t IN SELECT DISTINCT tablename FROM pg_policies WHERE schemaname = 'public' AND policyname LIKE 'tsi\_org%' LOOP
        EXECUTE format('ALTER TABLE public.%I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;
