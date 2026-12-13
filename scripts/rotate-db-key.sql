-- rotate-db-key.sql
-- Re-encrypts everything protected by DB_ENCRYPTION_KEY with a new key, and stores the new key in app.enc_key.
-- One transaction: it all changes, or nothing does. Stop the application first. Run as a Postgres superuser.
-- Use scripts/rotate-db-key.sh, which passes the keys on standard input so they are not on a command line.
-- Needs the psql variable new_key. old_key defaults to the key the database holds.

\set ON_ERROR_STOP on
BEGIN;
-- Keep the keys out of the server log, also when a statement fails.
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
SET LOCAL log_min_duration_statement = -1;
SET LOCAL client_min_messages = notice;

\o /dev/null
\if :{?old_key}
\else
  SELECT current_setting('app.enc_key') AS old_key \gset
\endif
SELECT set_config('tsi.old_key', :'old_key', true), set_config('tsi.new_key', :'new_key', true);
\o

DO $$
DECLARE
  o text := current_setting('tsi.old_key');
  n text := current_setting('tsi.new_key');
  t record;
  total bigint := 0;
  done bigint;
  bad bigint;
BEGIN
  IF o = n THEN RAISE EXCEPTION 'The new key is the same as the current one.'; END IF;
  IF length(n) < 32 THEN RAISE EXCEPTION 'The new key must be at least 32 characters.'; END IF;
  LOCK TABLE operators, fiduciaries, apps, webhook_configs, nominations IN EXCLUSIVE MODE;

  -- Every encrypted column. A wrong old key stops at the first value.
  FOR t IN SELECT * FROM (VALUES
      ('operators', 'email_enc'), ('operators', 'mfa_secret_enc'),
      ('fiduciaries', 'email_enc'), ('fiduciaries', 'phone_enc'),
      ('apps', 'email_enc'), ('apps', 'phone_enc'),
      ('webhook_configs', 'secret_enc'),
      ('nominations', 'nominee_name_enc'), ('nominations', 'nominee_contact_enc')) AS c(tbl, col)
  LOOP
    EXECUTE format('UPDATE %I SET %I = encode(pgp_sym_encrypt(pgp_sym_decrypt(decode(%I, ''base64''), $1), $2), ''base64'') WHERE %I <> ''''',
                   t.tbl, t.col, t.col, t.col) USING o, n;
    GET DIAGNOSTICS done = ROW_COUNT;
    total := total + done;
    -- Reading it back with the new key raises an error if any value is wrong.
    EXECUTE format('SELECT count(pgp_sym_decrypt(decode(%I, ''base64''), $1)) FROM %I WHERE %I <> ''''', t.col, t.tbl, t.col) INTO bad USING n;
    RAISE NOTICE '%.%: %', t.tbl, t.col, done;
  END LOOP;

  -- The lookup values used to find an account by e-mail are made with the same key.
  FOR t IN SELECT * FROM (VALUES ('operators'), ('fiduciaries')) AS c(tbl)
  LOOP
    EXECUTE format('UPDATE %I SET email_hmac = encode(hmac(lower(trim(pgp_sym_decrypt(decode(email_enc, ''base64''), $1))), $1, ''sha256''), ''hex'') WHERE email_enc <> ''''',
                   t.tbl) USING n;
  END LOOP;
  RAISE NOTICE 're-encrypted values: %', total;
END $$;

\o /dev/null
SELECT format('ALTER DATABASE %I SET app.enc_key = %L', current_database(), current_setting('tsi.new_key')) \gexec
\o
COMMIT;
