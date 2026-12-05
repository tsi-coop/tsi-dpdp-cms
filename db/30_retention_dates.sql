-- 30_retention_dates.sql
-- Collection date per purpose. Each purpose of a consent record carries changed_at (when its answer last changed) and
-- collected_at (when the current "yes" was first given); the retention job counts from these.
--
--  * Fills both dates from history on each principal's CURRENT record (the one the retention job reads). History is
--    left as captured. consent_expiry is not rewritten.
--  * retention_baseline: when this was applied. A purpose that was already overdue then is not purged until the DPO
--    confirms it.
--  * retention_reviews: those overdue purposes, waiting for the DPO.
--
-- Safe to re-run. Apply with the application stopped, or run it again after the new version is deployed.

CREATE TABLE IF NOT EXISTS retention_baseline (
    only_row   BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    applied_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);
INSERT INTO retention_baseline (only_row) VALUES (TRUE) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS retention_backfill (
    fiduciary_id   UUID PRIMARY KEY REFERENCES fiduciaries(id) ON DELETE CASCADE,
    records_filled INTEGER NOT NULL,
    filled_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    audited_at     TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS retention_reviews (
    id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    fiduciary_id UUID NOT NULL REFERENCES fiduciaries(id) ON DELETE CASCADE,
    user_id      VARCHAR(255) NOT NULL,
    purpose_id   VARCHAR(255) NOT NULL,
    due_at       TIMESTAMP WITH TIME ZONE NOT NULL,
    status       VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'CONFIRMED', 'SUPERSEDED')),
    found_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    confirmed_by VARCHAR(255),
    confirmed_at TIMESTAMP WITH TIME ZONE,
    UNIQUE (fiduciary_id, user_id, purpose_id, due_at)
);
CREATE INDEX IF NOT EXISTS idx_retention_reviews_pending ON retention_reviews (fiduciary_id, due_at) WHERE status = 'PENDING';

-- Backfill -----------------------------------------------------------------------------------
WITH latest AS (
    SELECT DISTINCT ON (fiduciary_id, user_id) id, fiduciary_id, user_id, policy_id, created_at, data_point_consents
    FROM consent_records ORDER BY fiduciary_id, user_id, created_at DESC, id
), todo AS (
    SELECT * FROM latest l
    WHERE jsonb_typeof(l.data_point_consents) = 'array'
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(l.data_point_consents) e WHERE NOT e ? 'changed_at')
), hist AS (
    -- every earlier answer for each purpose of the current record, under the same policy
    SELECT t.id AS record_id, e ->> 'data_point_id' AS purpose, COALESCE(e -> 'consent_granted' = 'true'::jsonb, FALSE) AS yes, r.created_at AS at
    FROM todo t
    JOIN consent_records r ON r.fiduciary_id = t.fiduciary_id AND r.user_id = t.user_id AND r.policy_id = t.policy_id AND r.created_at <= t.created_at
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(r.data_point_consents) = 'array' THEN r.data_point_consents ELSE '[]'::jsonb END) e
), now_is AS (
    SELECT DISTINCT ON (record_id, purpose) record_id, purpose, yes FROM hist ORDER BY record_id, purpose, at DESC
), marks AS (
    SELECT n.record_id, n.purpose, n.yes,
           MAX(h.at) FILTER (WHERE h.yes <> n.yes) AS last_other,
           MAX(h.at) FILTER (WHERE h.yes)          AS last_yes
    FROM now_is n JOIN hist h USING (record_id, purpose)
    GROUP BY n.record_id, n.purpose, n.yes
), dates AS (
    SELECT m.record_id, m.purpose,
           (SELECT MIN(h.at) FROM hist h WHERE h.record_id = m.record_id AND h.purpose = m.purpose
                                           AND (m.last_other IS NULL OR h.at > m.last_other)) AS changed_at,
           -- the start of the last unbroken run of "yes"
           (SELECT MIN(h.at) FROM hist h WHERE h.record_id = m.record_id AND h.purpose = m.purpose AND h.yes
                AND h.at > COALESCE((SELECT MAX(n.at) FROM hist n WHERE n.record_id = m.record_id AND n.purpose = m.purpose AND NOT n.yes AND n.at < m.last_yes), '-infinity'::timestamptz)) AS collected_at
    FROM marks m
), rewritten AS (
    SELECT t.id, t.fiduciary_id,
           jsonb_agg(CASE WHEN e.value ? 'changed_at' OR d.record_id IS NULL THEN e.value
                          ELSE e.value || jsonb_strip_nulls(jsonb_build_object(
                               'changed_at',   to_char(d.changed_at   AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                               'collected_at', to_char(d.collected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))
                     END ORDER BY e.ord) AS entries
    FROM todo t
    CROSS JOIN LATERAL jsonb_array_elements(t.data_point_consents) WITH ORDINALITY AS e(value, ord)
    LEFT JOIN dates d ON d.record_id = t.id AND d.purpose = e.value ->> 'data_point_id'
    GROUP BY t.id, t.fiduciary_id
), updated AS (
    UPDATE consent_records c SET data_point_consents = w.entries
    FROM rewritten w WHERE c.id = w.id AND c.data_point_consents IS DISTINCT FROM w.entries
    RETURNING c.fiduciary_id
)
INSERT INTO retention_backfill (fiduciary_id, records_filled)
SELECT fiduciary_id, COUNT(*) FROM updated GROUP BY fiduciary_id
ON CONFLICT (fiduciary_id) DO UPDATE SET records_filled = retention_backfill.records_filled + EXCLUDED.records_filled,
                                         filled_at = NOW(), audited_at = NULL;
