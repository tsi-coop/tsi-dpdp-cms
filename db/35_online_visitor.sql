-- 35_online_visitor.sql
-- The website notice is the live policy of the persona online_visitor, used in full.
--
--  personas          'visitor' is renamed to 'online_visitor'. Every organisation has online_visitor and offline_visitor.
--  consent_policies  the same rename in data_subject_categories, in every language block.
--  app_policy_links  a website App no longer has purpose links. NOTE: its API key is then no longer limited to the
--                    purposes it was linked to.
-- A policy that names a visitor persona together with another one is left as it is: the widget cannot be activated
-- with it, and its next version has to separate them.
-- Safe to re-run.

INSERT INTO personas (fiduciary_id, persona_id, added_by)
SELECT fiduciary_id, 'online_visitor', added_by FROM personas WHERE persona_id = 'visitor'
ON CONFLICT DO NOTHING;
DELETE FROM personas WHERE persona_id = 'visitor';

INSERT INTO personas (fiduciary_id, persona_id, added_by)
SELECT f.id, d.persona_id, 'default'
  FROM fiduciaries f
 CROSS JOIN (VALUES ('online_visitor'), ('offline_visitor')) d(persona_id)
ON CONFLICT DO NOTHING;

UPDATE consent_policies cp
   SET policy_content = (
        SELECT jsonb_object_agg(e.key,
               CASE WHEN jsonb_typeof(e.value -> 'data_subject_categories') = 'array' AND e.value -> 'data_subject_categories' ? 'visitor'
                    THEN jsonb_set(e.value, '{data_subject_categories}',
                         (SELECT jsonb_agg(CASE WHEN v = '"visitor"'::jsonb THEN '"online_visitor"'::jsonb ELSE v END ORDER BY n)
                            FROM jsonb_array_elements(e.value -> 'data_subject_categories') WITH ORDINALITY a(v, n)))
                    ELSE e.value END)
          FROM jsonb_each(cp.policy_content) e)
 WHERE EXISTS (SELECT 1 FROM jsonb_each(cp.policy_content) e
                WHERE jsonb_typeof(e.value -> 'data_subject_categories') = 'array' AND e.value -> 'data_subject_categories' ? 'visitor');

DELETE FROM app_policy_links l USING apps a WHERE a.id = l.app_id AND a.app_type = 'website';

-- The widget no longer has a message for a signed-in child, so a saved translation of it is dropped.
UPDATE widget_settings w
   SET labels = (SELECT COALESCE(jsonb_object_agg(e.key, e.value #- '{widget_labels,guardian_message}'), '{}'::jsonb) FROM jsonb_each(w.labels) e)
 WHERE w.labels::text LIKE '%guardian_message%';
