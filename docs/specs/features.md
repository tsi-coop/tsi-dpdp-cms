# TSI DPDP CMS - Features

TSI DPDP CMS is a self-hosted, open-source consent management system for India's DPDP Act, 2023. It
publishes multilingual notices, captures and validates consent, handles Data Principal rights, erasure and
breach intimation, and keeps a tamper-evident audit trail, for a single Data Fiduciary or for many
isolated tenants.

This document describes release v0.6.2. The "⚠ Gaps" lists show what is missing or partial in each area. The
[Work Plan](#work-plan) sorts the work into minor fixes, features and decisions. This document is the record
of gaps. The ratings read what is built at feature level. They are not legal advice; counsel should confirm
the provisions and when they come into force.

## How Gaps Are Marked

The marks are a proposed scoping view, not an agreed roadmap. The test for *Baseline*: without it, an
organisation using the CMS could miss a DPDP duty the CMS claims to support, hold wrong or unprotected
evidence, or be unable to run it safely.

| Mark | Meaning |
|---|---|
| 🔴 Baseline | A baseline CMS should address it. Where it says *decide*, a decision comes before any build |
| 🔵 Later | Useful for scale, convenience or higher assurance; not needed for a baseline |
| ⚪ Out of scope | Belongs to the organisation, its application or its infrastructure; the CMS documents it |

## Platform & Access

Stakeholders: Admin; DPO (own fiduciary's operators)

- Complete first-run setup with a one-time setup token
- Onboard Data Fiduciaries, verify domain ownership through DNS, and deactivate them
- Register Apps (Data Fiduciary systems and Data Processors) and issue, deactivate and revoke API keys with
  permission scopes; mark each App as website, walk-in desk, mobile or other and list a website's web addresses
- A website App has two separate switches, the hosted widget and its own banner (the App's API key); either may be activated or deactivated at any time, to move from one approach to the other. Apps -> Manage opens a first screen offering both routes, each with its own short wizard and its own Deactivate
- The DPO activates every App before its key works; a deactivated App takes no new consent while withdrawals,
  erasure and purges continue. Apps connected before the upgrade stay active, marked "not reviewed"
- Create, edit and deactivate console users with four built-in roles (Admin, DPO, Operator, Auditor); the
  Auditor is read-only
- Bind every DPO, Operator and Auditor to their own fiduciary; refusals are audited as `ACCESS_DENIED`
- Protect operator logins with TOTP MFA (mandatory in production for Admin, DPO and Auditor), expiring and
  revocable sessions, and login rate limits
- Recover an account with a Master Recovery Key
- Rebrand the console, rights portal, tour and report footers with `BRAND_NAME`

⚠ Gaps

- 🔵 Later: No custom role management; permissions are editable only in the `roles` table
- 🔵 Later: no OIDC SSO or email-OTP second factor; API-key expiry sweep and persisted multi-instance OTP
  lock-out are deferred
- 🔵 Later: Tenant isolation is enforced in application code only: no database row-level security and no
  database-per-tenant or schema-per-tenant mode (estimated 3-5 engineer-weeks and about 2 weeks)
- 🔵 Later: No central tenant class, and no database check that non-ADMIN operators have a fiduciary
- 🔵 Later: Console accessibility (WCAG-AA) is still open

## Policy, Notice & RoPA

Stakeholders: DPO

- Create versioned, multilingual JSON policies declaring purposes, legal basis, mandatory flags and
  retention
- Keep a list of valid personas per fiduciary; a policy names its persona, one live policy per persona, with
  `online_visitor` and `offline_visitor` built in
- Mark a purpose's `legal_basis_type` (consent, legitimate use or legal obligation); purposes not based on
  consent are shown for information and take no choice
- A purpose not based on consent names its DPDP Act s.7 clause (`legitimate_use_clause`, 7(a) to 7(i)) and says why
  (`legitimate_use_justification`). A new version is refused if a purpose has no type or a non-consent purpose has no
  clause; a missing justification is a warning. The RoPA registry carries both, its "Not consent (s.7 register)" filter
  and CSV are the legitimate-use register, and a change of basis at go-live is audited (`LEGAL_BASIS_CHANGED`)
- Each language of a notice says how to withdraw consent, with a link (`withdrawal_info`,
  `links.withdraw_consent_url`), and how to complain to the Data Protection Board (`board_complaint_info`),
  as DPDP s.5(1) and Rules r.3(c) ask, and the DPO's contact (`grievance_redressal_info`, s.8(9) and Rules r.9).
  A draft without them gets a warning; a version cannot be sent for review without them. A contact with no email
  address or phone number gets a warning. The widget shows them all, and the rights dashboard shows the DPO contact
  and the Board statement
- Replies to grievances and rights requests carry the DPO's contact (`dpo_contact`). Notification texts do not add
  it; the DPO adds it under Settings -> Notification Messages
- Publish a policy for review; it goes live when its RoPA activities are approved, and the old version is
  archived. Only one version of a policy is live at a time
- Derive RoPA activities from a policy, check completeness, approve them singly or in bulk, retire them,
  and export the register as CSV
- Close a purpose through a guided flow (withdraw consents, revise the policy, publish, approve) and reopen
  it later

⚠ Gaps


## Consent Capture & Validation

Stakeholders: Data Principals (through the fiduciary's application); Fiduciary and Processor systems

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
- Add the hosted consent widget to a website with one script tag, no backend and no API key: banner,
  preference centre and script gating from the live `online_visitor` policy; the DPO sets it up and activates
  it under Apps -> Manage -> Hosted widget (`examples/integration/website-widget`)
- Tell Google tags what a visitor chose (Google Consent Mode, for Google Tag Manager, Analytics and Ads): the DPO maps
  each purpose to Google's consent types in the widget setup; the web team adds a Tag Manager template to the container
  (no change to the website's pages) or one tag before the widget (0.6.2; see the
  [System Integration Guide](../guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode))
- Delete anonymous website visitors after a DPO-set period without activity (at least 365 days; off by default)
- Ask everyone again for a new policy version, with a reason; `get_active_consent` with an App key returns
  `reconsent`, `validate_consent` returns `reconsent_needed`, and the fiduciary's webhook gets one
  `policy_reconsent_required` event per version (the fiduciary asks its principals again)
- Link an App (not a website) to a policy and chosen purposes, so it reads and records only those

⚠ Gaps

- 🔵 Later: The widget serves anonymous visitors only: no rights requests, grievances, sign-in or
  children's consent from it, and no cookie scanning
- 🔵 Later: No SDKs. Google Tag Manager support is built in 0.6.2 (Consent Mode adapter and a Tag Manager template) but the template is not yet imported into a real container, and it is not in the Tag Manager Community Template Gallery; no cookie scanner, IAB TCF or Google-certified CMP status
- 🔵 Later: No interoperable portable consent standard; the wallet is a concept demo and the interoperability
  protocol is a separate proposal

## Children's Data

Stakeholders: Fiduciary applications (record), DPO and Auditor (review)

- Declare a principal as a minor and record the guardian verification and its reference
- Refuse validation of a minor's consent until the guardian is verified
- Mark a purpose `child_restricted` (tracking, behavioural monitoring or targeted advertising, DPDP s.9(3)): a child's
  "yes" for it is refused and audited, `validate_consent` answers `RESTRICTED_FOR_CHILD` for a child, and the RoPA shows
  and filters "Not for children"
- Review the Minor Consent Audit (OK, missing reference, reference mismatch) and export it

⚠ Gaps

- ⚪ Out of scope: The CMS does not verify age or guardian identity (a DigiLocker / API Setu integration is on the roadmap)
- 🔴 Baseline: guardians of persons with disabilities are not modelled
- 🔵 Later: the Rule exemptions for children's data are not modelled, including those from the s.9(3) restriction
- 🔴 Baseline: Guardian `proof_metadata` is copied into the append-only audit log, where it cannot be erased

## Data Principal Rights & Grievances

Stakeholders: Data Principals; DPO; Operator (assigned items)

- Sign in to the evaluation rights portal with an OTP; view and manage consents and history
- Request access or correction (s.11, s.12), tracked with a reference number, assignment, outcome and
  optional deadline; the DPO sees a data map of apps, purposes and RoPA entries
- Request erasure
- Nominate a person (s.14); contact details are stored encrypted and masked for the DPO
- Raise a grievance with reference number, channel, attachments and feedback on resolution
- DPO assigns, delegates, resolves and escalates grievances

⚠ Gaps

- 🔴 Baseline: The DPO console does not show the grievance reference number, channel, attachments or feedback
- ⚪ Out of scope: The CMS holds the processing map, not the personal data, so it cannot produce an access copy
- 🔴 Baseline: A console withdrawal or erasure does not require a grievance reference or written reason
- ⚪ Out of scope: The rights portal is an evaluation aid, not a product for Data Principals

## Erasure, Retention & Legal Holds

Stakeholders: DPO; Operator; Data Processors

- Raise purge requests on erasure, withdrawal, purpose closure or retention expiry, and remind the
  principal before a retention-driven erasure. An erasure also covers purposes resting on data the
  principal gave voluntarily (s.7(a)), as DPDP s.12(1) does
- Assign purges; processors report progress and confirm only their own app's purges
- Record who confirmed a purge and the processor's claimed record count, and optionally flag overdue ones
- Let a processor report a legal obligation to keep data
- Place time-bound legal holds with a written reason; deferred purges resume when the hold ends

⚠ Gaps

- 🔴 Baseline (decide, then build): No retention-policy editor or 7-year audit floor setting; retention comes from the policy and RoPA
- 🔴 Baseline (decide): Whether the CMS erases or pseudonymises its own copies, and how audit records are erased, are open
  legal decisions
- 🔴 Baseline: Edge cases in erasure (metadata scrub ordering, re-key tokens, de-identify path, legal-hold race,
  grievance attachments) are listed for review; per-principal scope tests are missing
- ⚪ Out of scope: The CMS cannot erase data inside processors' systems; the confirmed count is a claim
- 🔵 Later: No Data Processor dashboard or processor registry with DPA tracking

## Breach Management

Stakeholders: DPO

- Report a breach, with configurable breach types
- Notify affected principals, entered inline or bulk-uploaded by CSV
- Track the principal and Board deadlines (72 hours by default) with countdowns and alerts
- Record the Board intimation and its reference
- Download the Information report (interim while open) and the Action report as PDFs

⚠ Gaps

- 🔴 Baseline: Nature, location, likely impact, mitigation and person responsible are not structured fields
- 🔴 Baseline: Only one Board milestone is recorded, not initial intimation and detailed report separately
- 🔵 Later: No direct submission to the Data Protection Board

## Audit, Evidence & Reporting

Stakeholders: DPO, Auditor, Admin

- Search the append-only, hash-chained audit ledger and verify the chain on demand; a daily job verifies it
- Generate evidence certificates with a cryptographic trail and attestation (Legal Evidence Center)
- View the DPO and Admin dashboards
- Run background CSV exports: consent, principals, compliance, grievances, audit, parental consent, minor
  guardian audit, notification log, admin logs and RoPA

⚠ Gaps

- 🔴 Baseline: no restore test that recomputes the audit chain
- 🔵 Later: no yearly partitioning or archive of the audit log
- 🔵 Later: DPIA and audit reports are not stored in the CMS
- 🔵 Later: No access report

## Integration & Notifications

Stakeholders: Developers at Data Fiduciaries and Processors; DPO (configuration)

- Use the client REST API, described in the [OpenAPI spec](../api/openapi.yaml), with API keys or
  principal tokens
- Receive HMAC-signed webhooks for notifications, purges and OTPs, with a delivery log and retry
- Poll for notifications and purge requests as the reconciliation path
- Edit notification message templates
- Follow the guides for chatbot, voice helpline and website integration

⚠ Gaps

- 🔴 Baseline: New alert texts are English only
- 🔴 Baseline: Webhooks have no host allow-list, validated-IP-only connection or redirect refusal
- 🔵 Later: Console API functions are not fully covered by the OpenAPI spec

## Evaluation & Demonstrations

Stakeholders: Evaluators

- Follow the guided tour: policy configuration, consent verification, system integration, parental consent,
  voice consent (Sarvam AI) and the DPDP Wallet
- Start from sample policies and RoPAs for several sectors in `examples/`

These are illustrations, not production features. The parental consent demo uses a placeholder OTP.

## Security, Operations & Assurance Gaps

Cross-cutting items that do not belong to one feature area.

| Area | Gap | Mark |
|---|---|---|
| Principal ID protection | IDs stored in plain text; use opaque IDs and encrypt disk, backups and transport. Encryption of IDs is parked by decision; `DB_ENCRYPTION_KEY` and `TSI_LOOKUP_SALT` cannot be rotated without re-encrypting | ⚪ Out of scope (parked by decision); key rotation 🔵 Later |
| Deployment safeguards | Disk encryption, TLS and backups are not enforced by the application; no cross-border restriction list or DPO residence check | ⚪ Out of scope |
| CI and tests | No CI pipeline; database tests skip without a database | 🔴 Baseline |
| Monitoring | No alerts for bulk reads, repeated audit reads or failed logins; no `/healthz` or job heartbeat | 🔴 Baseline |
| Web hardening | Output escaping review, CSV formula injection, strict JSON rejection and per-function schemas remain | 🔴 Baseline |
| Supply chain | No SBOM or dependency scan; versions not pinned beyond the POM | 🔴 Baseline |
| Assurance | No pen-test suite or external report; several ISMS documents not written | 🔴 Baseline for the breach response runbook; 🔵 Later for external pen test and the rest |
| Platform | PostgreSQL 17 / OpenJDK 21 images and scaling beyond shared-database instances are proposed | 🔵 Later |

## Work Plan

### Minor fixes (0.6.x)

| # | Priority | Fix | Done when |
|---|---|---|---|
| F1 | P1 | Stop copying guardian proof into the audit log; decide separately about rows already written | New audit rows carry the verification log ID only, and a test asserts it |
| F2 | P2 | Show grievance reference, channel, attachments and feedback in the DPO console | Visible and checked in a browser |
| F3 | P2 | ~~Settle one rule for comparing purpose IDs~~ (done in 0.6.2: exact match everywhere) | Mixed-case and closed-purpose tests pass |
| F4 | P2 | Test per-principal erasure scope and review the erasure edge cases | Regression cases P7-01, P8-01 and P8-02 each have a test or a recorded reason they cannot occur |
| F5 | P2 | ~~Require the withdrawal route and complaint-to-Board statement in the policy schema~~ (done in 0.6.2); ~~require and show the DPO contact~~ (done in 0.6.2) | A policy without them is flagged or refused; display checked in a browser |
| F6 | P2 | Require a grievance reference or written reason for console withdrawal or erasure | The reason is audited as an operator action |
| F7 | P2 | Harden webhooks and the web layer | Allow-list, validated-IP connection and redirect refusal; escaping, CSV and JSON checks done |
| F8 | P2 | Add CI, dependency scan, SBOM, health check, security alerts and an audit restore test | Each runs and is documented |
| F9 | P3 | ~~Update the "Not done" notes in `docs/security/consent-capture.md`~~ (done in 0.6.2); write the breach response runbook | The runbook is written |

### Features

- Website Consent Widget: built in 0.6.2 (see the [System Integration Guide](../guides/system-integration-guide.md#website-consent-widget)). Cookie scanning follows
  later. The Google Tag Manager bridge (Consent Mode adapter and template) is built in 0.6.2, with the adapter route
  tested against a real container (see the [System Integration Guide](../guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode))
- Re-consent when a notice changes (P1): built in 0.6.2 as signals (`reconsent`, `reconsent_needed`, one webhook event
  per version, ask everyone again). Asking principals again, and enforcement, are the fiduciary's. Not built: a DPO
  count of principals on older versions
- Retention-policy editor with an audit-log floor (P1, after D1)
- Guardians of persons with disabilities
- Localised alerts
- Structured breach fields and separate Board milestones
- Database-enforced immutability of consent records (after D2)

### Later: enterprise offering

For larger or higher-risk deployments, such as health or children's data, or where database admins are not fully
trusted. Planned for a separate enterprise offering, not this open-source release. What is here now is enough for
smaller self-hosted systems, if the database is kept private, backups are kept off the server, and the daily audit
chain check is watched.

- A separate database account for the app, with no rights to change tables or switch off triggers. Today the
  default Docker setup uses `tsi_admin`, which owns the tables
- Send the audit chain's latest hash outside the database each day, so a rebuilt chain is caught
- A job that compares active consent records with their audit entries and flags any difference
- Write consent events to the audit log at once, not about every 2 minutes, so a crash cannot lose them

### Decisions

| # | Priority | Decision |
|---|---|---|
| D1 | P1 | The 7-year retention floor: which records it applies to |
| D2 | P2 | With counsel: erasure or pseudonymisation of the CMS's own copies, and erasure of audit records |

## Accepted Differences

No action unless the decision changes: principal ID encryption, HMAC lookup, console masking and audited
reveal are parked; the capture path is stored in `capture_mechanism`, not `consent_mechanism`; true/false is
required for each purpose named, not every declared purpose; a minor's consent is recorded before guardian
verification but does not validate until verified; only the processor's claimed purge count is stored;
closing a purpose always erases.

Consent expires at the end of each purpose's retention period. It does not stay open until withdrawn. There is
no fixed quarterly purpose review: the Act asks for none. The DPO closes a purpose when it is no longer needed
(s.8(7)), and the person is told 5 days before their consent expires. This was decided in 0.6.2, in place of the
open-ended consent and quarterly review proposals (DD-01, DD-05).

`consent_records` is append-only by the CMS's code, not by a database rule. Each change adds a new record linked
to the one it replaces. The CMS changes old records in only four ways, each audited: marking a record inactive,
`link_user`, the retention date correction, and anonymous visitor deletion. Every consent action is also in the
tamper-evident audit log. A database rule waits for D2, because erasing the CMS's own copies would change what it
must allow.

## What the CMS Does Not Do

It does not secure the fiduciary's own systems, verify a parent's or principal's identity, erase data inside
processors' systems, produce personal data for an access request, decide the lawful basis, submit anything
to the Board, or make an organisation compliant. It is not a registered Consent Manager. It supports
compliance and provides evidence.
