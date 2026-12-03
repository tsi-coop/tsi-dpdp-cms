# TSI DPDP CMS - Features

TSI DPDP CMS is a self-hosted, open-source consent management system for India's DPDP Act, 2023. It
publishes multilingual notices, captures and validates consent, handles Data Principal rights, erasure and
breach intimation, and keeps a tamper-evident audit trail, for a single Data Fiduciary or for many
isolated tenants.

This document describes software release v0.6.1. **⚠ Gap** lines mark what is missing or partial in each
area. References such as *Act 1*, *Eng*, *Design* and *A2* point to [Gaps and roadmap](../plan/gaps.md)
(section 1, 2, 3 and 5), which is the source of record. Nothing here is legal advice.

## How Gaps Are Marked

The marks are a proposed scoping view, not an agreed roadmap. The test for *Baseline*: without it, an
organisation using the CMS could miss a DPDP duty the CMS claims to support, hold wrong or unprotected
evidence, or be unable to run it safely.

| Mark | Meaning |
|---|---|
| 🔴 **Baseline** | A baseline CMS should address it. Where it says *decide*, a decision comes before any build |
| 🔵 **Later** | Useful for scale, convenience or higher assurance; not needed for a baseline |
| ⚪ **Out of scope** | Belongs to the organisation, its application or its infrastructure; the CMS documents it |

## Platform & Access

**Stakeholders:** Admin; DPO (own fiduciary's operators)

- Complete first-run setup with a one-time setup token
- Onboard Data Fiduciaries, verify domain ownership through DNS, and deactivate them
- Register Apps (Data Fiduciary systems and Data Processors) and issue, deactivate and revoke API keys with
  permission scopes
- Create, edit and deactivate console users with four built-in roles (Admin, DPO, Operator, Auditor); the
  Auditor is read-only
- Bind every DPO, Operator and Auditor to their own fiduciary; refusals are audited as `ACCESS_DENIED`
- Protect operator logins with TOTP MFA (mandatory in production for Admin, DPO and Auditor), expiring and
  revocable sessions, and login rate limits
- Recover an account with a Master Recovery Key
- Rebrand the console, rights portal, tour and report footers with `BRAND_NAME`

**⚠ Gaps**

- 🔵 **Later**: No custom role management; permissions are editable only in the `roles` table (*Design*)
- 🔵 **Later**: no OIDC SSO or email-OTP second factor; API-key expiry sweep and persisted multi-instance OTP
  lock-out are deferred (*Eng, Design*)
- 🔵 **Later**: Tenant isolation is enforced in application code only: no database row-level security and no
  database-per-tenant or schema-per-tenant mode (*Eng*)
- 🔵 **Later**: Console accessibility (WCAG-AA) is still open (*Design*)

## Policy, Notice & RoPA

**Stakeholders:** DPO

- Create versioned, multilingual JSON policies declaring purposes, legal basis, mandatory flags and
  retention
- Publish a policy for review; it goes live when its RoPA activities are approved, and the old version is
  archived. Only one version of a policy is live at a time
- Derive RoPA activities from a policy, check completeness, approve them singly or in bulk, retire them,
  and export the register as CSV
- Close a purpose through a guided flow (withdraw consents, revise the policy, publish, approve) and reopen
  it later

**⚠ Gaps**

- 🔴 **Baseline**: No re-consent support when a notice changes: no `reconsent_needed` signal and no view of principals on an
  older version (*Act 1, A2*, P1)
- 🔴 **Baseline**: Legitimate uses (s.7) have no first-class register; processing is handled as consent-based (*Act 2*)
- 🔴 **Baseline**: No flag or block for tracking, behavioural monitoring or targeted advertising aimed at children (*Act 3*)
- 🔴 **Baseline**: The policy schema does not require the withdrawal route or complaint-to-Board statement (*Act 6*)
- 🔴 **Baseline** (decide): The open-ended consent and quarterly purpose review decisions (DD-01, DD-05) are not taken (*A4*, P1)
- 🔴 **Baseline**: Purpose ID comparison differs in case sensitivity between closed-purpose checks and consent validation
  (*A6*)

## Consent Capture & Validation

**Stakeholders:** Data Principals (through the fiduciary's application); Fiduciary and Processor systems

- Fetch the active policy and render its notice in the principal's language
- Record consent for all, some or one purpose; other choices are carried over with their original version
  and expiry
- Keep evidence with each record: capture mechanism, observed address and user agent, what the caller
  claimed, and the record it superseded
- Validate consent in real time before processing; expired, withdrawn or unverified consent is refused
- Link an anonymous visitor to a signed-in user
- Preview the consequences of a withdrawal, then withdraw
- Integrate a website with the reference consent banner, preference centre and privacy page in
  `examples/integration/website-consent`

**⚠ Gaps**

- 🔴 **Baseline**: `validate_consent` does not say that a newer policy version is active (*Act 1, A2*)
- 🔴 **Baseline**: `consent_records` is append-only by convention, not by database rule (*Eng*)
- 🔵 **Later**: No SDKs, packaged banner, GTM template or restricted public site key (*Design*)
- 🔵 **Later**: No interoperable portable consent standard; the wallet is a concept demo and the interoperability
  protocol is a separate proposal (*Design*)

## Children's Data

**Stakeholders:** Fiduciary applications (record), DPO and Auditor (review)

- Declare a principal as a minor and record the guardian verification and its reference
- Refuse validation of a minor's consent until the guardian is verified
- Review the Minor Consent Audit (OK, missing reference, reference mismatch) and export it

**⚠ Gaps**

- ⚪ **Out of scope**: The CMS does not verify age or guardian identity (a DigiLocker / API Setu integration is on the roadmap, *Design*)
- 🔴 **Baseline**: guardians of persons with disabilities are not modelled (*Act 3*)
- 🔵 **Later**: the Rule exemptions for children's data are not modelled (*Act 3*)
- 🔴 **Baseline**: Guardian `proof_metadata` is copied into the append-only audit log, where it cannot be erased (*A1*, P1)

## Data Principal Rights & Grievances

**Stakeholders:** Data Principals; DPO; Operator (assigned items)

- Sign in to the evaluation rights portal with an OTP; view and manage consents and history
- Request access or correction (s.11, s.12), tracked with a reference number, assignment, outcome and
  optional deadline; the DPO sees a data map of apps, purposes and RoPA entries
- Request erasure
- Nominate a person (s.14); contact details are stored encrypted and masked for the DPO
- Raise a grievance with reference number, channel, attachments and feedback on resolution
- DPO assigns, delegates, resolves and escalates grievances

**⚠ Gaps**

- 🔴 **Baseline**: The DPO console does not show the grievance reference number, channel, attachments or feedback (*A5*)
- ⚪ **Out of scope**: The CMS holds the processing map, not the personal data, so it cannot produce an access copy (*Act 7*,
  section 4)
- 🔴 **Baseline**: A console withdrawal or erasure does not require a grievance reference or written reason (*Eng*)
- ⚪ **Out of scope**: The rights portal is an evaluation aid, not a product for Data Principals

## Erasure, Retention & Legal Holds

**Stakeholders:** DPO; Operator; Data Processors

- Raise purge requests on erasure, withdrawal, purpose closure or retention expiry, and remind the
  principal before a retention-driven erasure
- Assign purges; processors report progress and confirm only their own app's purges
- Record who confirmed a purge and the processor's claimed record count, and optionally flag overdue ones
- Let a processor report a legal obligation to keep data
- Place time-bound legal holds with a written reason; deferred purges resume when the hold ends

**⚠ Gaps**

- 🔴 **Baseline** (decide, then build): No retention-policy editor or 7-year audit floor setting; retention comes from the policy and RoPA
  (*Act 5, A3*, P1)
- 🔴 **Baseline** (decide): Whether the CMS erases or pseudonymises its own copies is an open legal decision (*Act 5, A8*)
- 🔴 **Baseline**: Edge cases in erasure (metadata scrub ordering, re-key tokens, de-identify path, legal-hold race,
  grievance attachments) are listed for review; per-principal scope tests are missing (*Eng, A7*)
- ⚪ **Out of scope**: The CMS cannot erase data inside processors' systems; the confirmed count is a claim (section 4)
- 🔵 **Later**: No Data Processor dashboard or processor registry with DPA tracking (*Design*)

## Breach Management

**Stakeholders:** DPO

- Report a breach, with configurable breach types
- Notify affected principals, entered inline or bulk-uploaded by CSV
- Track the principal and Board deadlines (72 hours by default) with countdowns and alerts
- Record the Board intimation and its reference
- Download the Information report (interim while open) and the Action report as PDFs

**⚠ Gaps**

- 🔴 **Baseline**: Nature, location, likely impact, mitigation and person responsible are not structured fields (*Act 4*)
- 🔴 **Baseline**: Only one Board milestone is recorded, not initial intimation and detailed report separately (*Act 4*)
- 🔵 **Later**: No direct submission to the Data Protection Board (*Design*)

## Audit, Evidence & Reporting

**Stakeholders:** DPO, Auditor, Admin

- Search the append-only, hash-chained audit ledger and verify the chain on demand; a daily job verifies it
- Generate evidence certificates with a cryptographic trail and attestation (Legal Evidence Center)
- View the DPO and Admin dashboards
- Run background CSV exports: consent, principals, compliance, grievances, audit, parental consent, minor
  guardian audit, notification log, admin logs and RoPA

**⚠ Gaps**

- 🔴 **Baseline**: no restore test that recomputes the audit chain (*Eng*)
- 🔵 **Later**: no yearly partitioning or archive of the audit log (*Eng*)
- 🔵 **Later**: DPIA and audit reports are not stored in the CMS (*Act 7*)
- 🔵 **Later**: No access report (*Eng*)

## Integration & Notifications

**Stakeholders:** Developers at Data Fiduciaries and Processors; DPO (configuration)

- Use the client REST API, described in the [OpenAPI spec](../api/openapi.yaml), with API keys or
  principal tokens
- Receive HMAC-signed webhooks for notifications, purges and OTPs, with a delivery log and retry
- Poll for notifications and purge requests as the reconciliation path
- Edit notification message templates
- Follow the guides for chatbot, voice helpline and website integration

**⚠ Gaps**

- 🔴 **Baseline**: New alert texts are English only (*Act 6*)
- 🔴 **Baseline**: Webhooks have no host allow-list, validated-IP-only connection or redirect refusal (*Eng*)
- 🔵 **Later**: Console API functions are not fully covered by the OpenAPI spec

## Evaluation & Demonstrations

**Stakeholders:** Evaluators

- Follow the guided tour: policy configuration, consent verification, system integration, parental consent,
  voice consent (Sarvam AI) and the DPDP Wallet
- Start from sample policies and RoPAs for several sectors in `examples/`

These are illustrations, not production features. The parental consent demo uses a placeholder OTP.

## Security, Operations & Assurance Gaps

Cross-cutting items that do not belong to one feature area.

| Area | Gap | Ref | Mark |
|---|---|---|---|
| Principal ID protection | IDs stored in plain text; use opaque IDs and encrypt disk, backups and transport. Encryption of IDs is parked by decision; `DB_ENCRYPTION_KEY` and `TSI_LOOKUP_SALT` cannot be rotated without re-encrypting | *Eng* | ⚪ **Out of scope** (parked by decision); key rotation 🔵 **Later** |
| Deployment safeguards | Disk encryption, TLS and backups are not enforced by the application; no cross-border restriction list or DPO residence check | *Act 7* | ⚪ **Out of scope** |
| CI and tests | No CI pipeline; database tests skip without a database | *Eng* | 🔴 **Baseline** |
| Monitoring | No alerts for bulk reads, repeated audit reads or failed logins; no `/healthz` or job heartbeat | *Eng* | 🔴 **Baseline** |
| Web hardening | Output escaping review, CSV formula injection, strict JSON rejection and per-function schemas remain | *Eng* | 🔴 **Baseline** |
| Supply chain | No SBOM or dependency scan; versions not pinned beyond the POM | *Eng* | 🔴 **Baseline** |
| Assurance | No pen-test suite or external report; several ISMS documents not written | *Eng* | 🔴 **Baseline** for the breach response runbook; 🔵 **Later** for external pen test and the rest |
| Platform | PostgreSQL 17 / OpenJDK 21 images and scaling beyond shared-database instances are proposed | *Design* | 🔵 **Later** |
| Documentation | "Not done" notes in `docs/security/consent-capture.md` are out of date | *A9* | 🔴 **Baseline** |

## Priority Actions

From section 5 of [Gaps and roadmap](../plan/gaps.md), checked against `main` on 3 December 2026.

| # | Priority | Action | Mark |
|---|---|---|---|
| A1 | P1 | Stop copying guardian proof into the audit log | 🔴 **Baseline** |
| A2 | P1 | Build re-consent | 🔴 **Baseline** |
| A3 | P1 | Decide the 7-year retention floor, then build retention policy management | 🔴 **Baseline** |
| A4 | P1 | Decide open-ended consent and the quarterly purpose review (DD-01, DD-05) | 🔴 **Baseline** |
| A5 | P2 | Show grievance reference, channel, attachments and feedback in the DPO console | 🔴 **Baseline** |
| A6 | P2 | Test mixed-case purpose IDs and closed purposes | 🔴 **Baseline** |
| A7 | P2 | Test per-principal erasure scope | 🔴 **Baseline** |
| A8 | P2 | Decide erasure or pseudonymisation of the CMS's own copies | 🔴 **Baseline** |
| A9 | P3 | Update the consent capture notes | 🔴 **Baseline** |

### Baseline items without an action number

These are marked Baseline above but are not in A1-A9:

- Legitimate-use register (s.7)
- Children's tracking and targeted-advertising flag; guardians of persons with disabilities
- Required Rule 3 notice items and localised alerts
- Structured breach fields and separate Board milestones
- Database-enforced immutability of consent records
- Written reason for operator-initiated withdrawal or erasure
- Webhook hardening, web hardening, CI, dependency scan and SBOM
- Health check, security alerts, audit restore test and breach response runbook

## What the CMS Does Not Do

It does not secure the fiduciary's own systems, verify a parent's or principal's identity, erase data inside
processors' systems, produce personal data for an access request, decide the lawful basis, submit anything
to the Board, or make an organisation compliant. It is not a registered Consent Manager. It supports
compliance and provides evidence.
