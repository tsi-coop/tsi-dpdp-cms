-- 29_personas.sql
-- The persona list (v0.6.x). A policy names the people it covers in data_subject_categories; each fiduciary keeps
-- the list of valid values, so that "customer" and "customers" cannot pass as two different personas.
-- Seeds the defaults and every persona already used by a policy that is not archived. Active policies are not changed.
-- Safe to re-run: a default the DPO has removed is not put back.

CREATE TABLE IF NOT EXISTS personas (
    fiduciary_id UUID NOT NULL REFERENCES fiduciaries(id) ON DELETE CASCADE,
    persona_id VARCHAR(255) NOT NULL,
    added_by VARCHAR(255),
    added_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (fiduciary_id, persona_id)
);

INSERT INTO personas (fiduciary_id, persona_id, added_by)
SELECT f.id, d.persona_id, 'default'
  FROM fiduciaries f
 CROSS JOIN (VALUES ('visitor'), ('customer'), ('employee')) d(persona_id)
 WHERE NOT EXISTS (SELECT 1 FROM personas p WHERE p.fiduciary_id = f.id)
ON CONFLICT DO NOTHING;

-- Personas are read from the English block, else the first language by code (the same rule as PersonaRules).
INSERT INTO personas (fiduciary_id, persona_id, added_by)
SELECT DISTINCT cp.fiduciary_id, s.v #>> '{}', 'upgrade'
  FROM consent_policies cp
 CROSS JOIN LATERAL (SELECT COALESCE(cp.policy_content -> 'en',
        (SELECT e.value FROM jsonb_each(cp.policy_content) e ORDER BY e.key COLLATE "C" LIMIT 1)) AS block) b
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(b.block -> 'data_subject_categories') = 'array'
        THEN b.block -> 'data_subject_categories' ELSE '[]'::jsonb END) s(v)
 WHERE cp.status <> 'ARCHIVED' AND jsonb_typeof(s.v) = 'string'
   AND btrim(s.v #>> '{}') <> '' AND length(s.v #>> '{}') <= 255
ON CONFLICT DO NOTHING;
