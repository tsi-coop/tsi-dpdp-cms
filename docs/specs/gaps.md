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
| Supply chain | No dependency scan and no SBOM. Nothing checks the Java libraries in `pom.xml` or the `jetty:jdk17` base image (OS packages, JDK, Jetty) for known vulnerabilities, and no release lists what it ships. Proposed: a CycloneDX SBOM from the Maven build and one for the Docker image, kept with each release; `scripts/scan-dependencies.sh` running Trivy on `pom.xml` and the built image, failing on high or critical findings, as a release step; Dependabot for Maven, the base image and GitHub Actions. Decide: whether to use Trivy. |
| Supply chain | Pages load scripts from other sites. Tailwind's Play CDN (unpinned, no integrity check, not meant for production) is on 34 pages, including the login page and every console page. qrcodejs 1.0.0 from cdnjs is on the login page and the rights dashboard. SheetJS `xlsx` 0.18.5 from cdnjs is on the audit page; its known CVEs are in reading files, and the page only writes them. These scripts can read typed passwords, the two-step sign-in secret and the session token. Proposed: build Tailwind into a static CSS file, and serve pinned copies of qrcodejs and `xlsx` from `web/vendor/` with recorded hashes. Decide: whether this is part of the supply chain gap or its own step. |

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
| Audit and evidence | No access report. Reads are not recorded, so there are no alerts for bulk reads or repeated audit reads. |
| Integration | The OpenAPI spec does not yet cover all console functions. |
