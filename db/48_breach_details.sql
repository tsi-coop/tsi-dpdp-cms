-- 48_breach_details.sql
-- What rule 7 asks to be told about a personal data breach, beyond its description (v0.7).
--
--  location              where it happened                                  (Board, r.7(2)(a))
--  consequences          what it is likely to mean for the people affected  (each person, r.7(1)(b); Board)
--  risk_measures         what is being done to reduce the risk              (each person, r.7(1)(c); Board)
--  cause                 the events and reasons that led to it              (Board, r.7(2)(b)(ii))
--  responsible_findings  findings on who caused it                          (Board, r.7(2)(b)(iv))
--  prevention            what is being done so it does not happen again     (Board, r.7(2)(b)(v))
--
-- Breaches reported before this stay NULL. Safe to re-run.

ALTER TABLE breach_incidents ADD COLUMN IF NOT EXISTS location TEXT;
ALTER TABLE breach_incidents ADD COLUMN IF NOT EXISTS consequences TEXT;
ALTER TABLE breach_incidents ADD COLUMN IF NOT EXISTS risk_measures TEXT;
ALTER TABLE breach_incidents ADD COLUMN IF NOT EXISTS cause TEXT;
ALTER TABLE breach_incidents ADD COLUMN IF NOT EXISTS responsible_findings TEXT;
ALTER TABLE breach_incidents ADD COLUMN IF NOT EXISTS prevention TEXT;
