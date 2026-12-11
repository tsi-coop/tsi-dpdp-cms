# TSI DPDP CMS - Known Gaps

This is the record of what is missing or partial, as of release v0.6.2. For what is built, see [features.md](features.md).

A gap is listed when, without it, an organisation using the CMS could miss a DPDP duty the CMS claims to support, hold wrong or unprotected evidence, or be unable to run the CMS safely. The order is a proposed plan, not an agreed roadmap. It is not legal advice.

## How the order works

- P1: first.
- P2: next.
- Not yet scheduled: agreed as gaps, with no priority yet.
- Later: after all of the above.

"Decide" means a decision comes before any build.

## P1

None open.

## P2

| Area | Gap |
|---|---|
| Audit and evidence | No restore test that recomputes the audit chain. |
| Integration | Webhooks have no host allow-list, do not connect only to validated addresses, and do not refuse redirects. |
| Monitoring | No alerts for bulk reads, repeated audit reads or failed logins. No `/healthz` endpoint or job heartbeat. |
| Web hardening | Output escaping review, CSV formula injection, and strict rejection of malformed JSON remain. |
| Supply chain | No dependency scan and no SBOM. |

## Not yet scheduled

| Area | Gap |
|---|---|
| Children's data | Guardians of persons with disabilities are not modelled. |
| Erasure and retention | `consent_records` is append-only by the CMS's code, not by a database rule. The CMS now never changes or deletes them, so the rule can refuse every update and delete. |
| Breach management | Nature, location, likely impact, mitigation and the person responsible are not structured fields. |
| Breach management | Only one Board milestone is recorded. The initial intimation and the detailed report are not recorded separately. |
| Breach management | No breach response runbook. |
| Audit and evidence | The audit chain's latest hash is not sent outside the database each day, so a rebuilt chain would not be detected. |
| Audit and evidence | No job compares active consent records with their audit entries. |
| Audit and evidence | Consent events reach the audit log about every 2 minutes, not at once. A crash can lose them. |
| Integration | New alert texts are in English only. |
| Database account | The application's database account can change tables and switch off triggers. The default Docker setup uses `tsi_admin`, which owns the tables. |
| Key rotation | `DB_ENCRYPTION_KEY` and `TSI_LOOKUP_SALT` cannot be rotated without re-encrypting the data. |
| Assurance | No external penetration test. Several ISMS documents are not written. |

## Later

| Area | Gap |
|---|---|
| Platform | Console accessibility to WCAG 2.1 AA. |
| Consent capture | The website widget serves anonymous visitors only. Signed-in users get no rights requests, grievances or children's consent through it. |
| Consent capture | The Google Tag Manager template is not yet tested in a real container, nor listed in the Community Template Gallery. |
| Children's data | The Rules' exemptions for children's data are not modelled, including exemptions from the s.9(3) restriction. |
| Audit and evidence | No access report. |
| Integration | The OpenAPI spec does not yet cover all console functions. |
