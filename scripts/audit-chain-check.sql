-- Recomputes the audit ledger's hash chain from the raw rows and reports whether it is intact.
-- Run it through scripts/verify-audit-chain.sh. It only reads audit_logs: the helper function and the
-- working table live in this session's temporary schema and disappear when it ends.
--
-- The rule is the one in src/org/tsicoop/dpdpcms/util/AuditChain.java (hash_version 2). Each row's hash is
--   base64( sha256( "v2" + field(prev_log_hash) + field(fiduciary_id) + field(user_id) + field(service_type)
--                    + field(service_id) + field(audit_action) + field(event time) + field(context_details) ) )
-- where field(v) is "|<length>:<v>", or "|-1:" when v is empty (NULL), and the event time is the stored
-- timestamp to the millisecond, as 2026-12-11T09:30:01.123. The length counts characters the way Java does,
-- so a character outside the Basic Multilingual Plane (an emoji, for example) counts as two.
-- Each row must also point to the hash of the row before it (the first row to GENESIS_BLOCK or nothing).
-- Rows with hash_version 1 were hashed by an older rule that cannot be recomputed: only their link is checked.
--
-- psql variable: show = how many rows to walk through step by step (0 for none).

SET client_min_messages = warning;
SET tsi.org = '*'; -- the whole chain, also for an account that row-level security applies to (db/47)

CREATE OR REPLACE FUNCTION pg_temp.chain_field(v text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN v IS NULL THEN '|-1:'
              ELSE '|' || (char_length(v) + char_length(regexp_replace(v, '[^\U00010000-\U0010FFFF]', '', 'g')))::text || ':' || v END
$$;

DROP TABLE IF EXISTS pg_temp.chain_check;
CREATE TEMP TABLE chain_check AS
WITH rows AS (
  SELECT seq, id, fiduciary_id, user_id, service_type, service_id, audit_action, context_details,
         prev_log_hash, current_log_hash, hash_version,
         to_char(date_trunc('milliseconds', "timestamp"), 'YYYY-MM-DD"T"HH24:MI:SS.MS') AS event_time,
         row_number() OVER (ORDER BY seq) AS n,
         lag(current_log_hash) OVER (ORDER BY seq) AS expected_prev
  FROM audit_logs
), hashed AS (
  SELECT rows.*,
         'v2' || pg_temp.chain_field(prev_log_hash) || pg_temp.chain_field(fiduciary_id::text) || pg_temp.chain_field(user_id)
              || pg_temp.chain_field(service_type) || pg_temp.chain_field(service_id::text) || pg_temp.chain_field(audit_action)
              || pg_temp.chain_field(event_time) || pg_temp.chain_field(context_details) AS hashed_text
  FROM rows
)
SELECT h.*,
       CASE WHEN hash_version >= 2 THEN encode(digest(convert_to(hashed_text, 'UTF8'), 'sha256'), 'base64') END AS recomputed,
       CASE WHEN n = 1 THEN prev_log_hash IS NULL OR prev_log_hash = 'GENESIS_BLOCK'
            ELSE expected_prev IS NOT NULL AND prev_log_hash = expected_prev END AS link_ok
FROM hashed h;

ALTER TABLE chain_check ADD COLUMN problem text;
UPDATE chain_check SET problem = NULLIF(concat_ws('+',
         CASE WHEN NOT link_ok THEN 'LINK_MISMATCH' END,
         CASE WHEN hash_version >= 2 AND recomputed IS DISTINCT FROM current_log_hash THEN 'HASH_MISMATCH' END), '');

-- Step-by-step walk of the first rows.
SELECT format(E'Row %s (seq %s, %s, %s)\n  hashed text   : %s\n  previous hash : %s   link: %s\n  stored hash   : %s\n  recomputed    : %s   hash: %s\n',
              n, seq, event_time, audit_action,
              CASE WHEN char_length(hashed_text) > 160 THEN left(hashed_text, 157) || '...' ELSE hashed_text END,
              coalesce(prev_log_hash, '(none)'), CASE WHEN link_ok THEN 'OK' ELSE 'BROKEN' END,
              current_log_hash,
              coalesce(recomputed, '(not recomputed: hash_version 1)'),
              CASE WHEN hash_version < 2 THEN 'link only' WHEN recomputed = current_log_hash THEN 'OK' ELSE 'BROKEN' END)
FROM chain_check WHERE n <= :show ORDER BY n;

-- Broken rows (the first 20).
SELECT format('BREAK seq %s (id %s): %s', seq, id, problem)
FROM chain_check WHERE problem IS NOT NULL ORDER BY seq LIMIT 20;

-- Summary. The wrapper reads the RESULT line.
SELECT format(E'rows checked        : %s\nrows verified       : %s\nlink-only (legacy)  : %s\nbreaks              : %s\nfirst break         : %s\nRESULT: %s',
              count(*),
              count(*) FILTER (WHERE problem IS NULL AND hash_version >= 2),
              count(*) FILTER (WHERE hash_version < 2),
              count(*) FILTER (WHERE problem IS NOT NULL),
              coalesce((SELECT 'seq ' || seq || ' (' || problem || ')' FROM chain_check WHERE problem IS NOT NULL ORDER BY seq LIMIT 1), 'none'),
              CASE WHEN count(*) FILTER (WHERE problem IS NOT NULL) = 0 THEN 'INTACT' ELSE 'BROKEN' END)
FROM chain_check;
