# TSI DPDP CMS - Features

TSI DPDP CMS is a self-hosted, open-source consent management system for India's DPDP Act, 2023. It
publishes multilingual notices, captures and validates consent, handles Data Principal rights, erasure and
breach intimation, and keeps a tamper-evident audit trail, for a single Data Fiduciary or for many
isolated tenants.

This document describes release v0.6.2. The "⚠ Gaps" lists show what is missing or partial in each area. This document is
the record of gaps. The ratings read what is built at feature level. They are not legal advice; counsel should confirm
the provisions and when they come into force.

## How Gaps Are Marked

Each gap is marked 🔴. A gap is listed when, without it, an organisation using the CMS could miss a DPDP duty
the CMS claims to support, hold wrong or unprotected evidence, or be unable to run it safely. This is a proposed
scoping view, not an agreed roadmap.

P1 and P2 give the order of work: P1 first. A gap with no priority is not yet scheduled. A gap marked
Later comes after the others. Where a gap says *decide*, a decision comes before any build.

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

- 🔴 Later: Console accessibility (WCAG-AA)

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
  it later. Closing a purpose always erases its data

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
  (no change to the website's pages) or one tag before the widget (0.6.2)
- Delete anonymous website visitors after a DPO-set period without activity (at least 365 days; off by default)
- Ask everyone again for a new policy version, with a reason; `get_active_consent` with an App key returns
  `reconsent`, `validate_consent` returns `reconsent_needed`, and the fiduciary's webhook gets one
  `policy_reconsent_required` event per version (the fiduciary asks its principals again)
- Link an App (not a website) to a policy and chosen purposes, so it reads and records only those

⚠ Gaps

- 🔴 Later: The widget serves anonymous visitors only: no rights requests, grievances or children's consent for
  signed-in users
- 🔴 Later: The Tag Manager template is not yet tested in a real container or listed in the Community Template Gallery

## Children's Data

Stakeholders: Fiduciary applications (record), DPO and Auditor (review)

- Declare a principal as a minor and record the guardian verification and its reference
- Refuse validation of a minor's consent until the guardian is verified
- Mark a purpose `child_restricted` (tracking, behavioural monitoring or targeted advertising, DPDP s.9(3)): a child's
  "yes" for it is refused and audited, `validate_consent` answers `RESTRICTED_FOR_CHILD` for a child, and the RoPA shows
  and filters "Not for children"
- Review the Minor Consent Audit (OK, missing reference, reference mismatch) and export it

⚠ Gaps

- 🔴 Guardians of persons with disabilities are not modelled
- 🔴 P1: Guardian `proof_metadata` is copied into the append-only audit log, where it cannot be erased.
  Stop copying it; decide separately about rows already written
- 🔴 Later: The Rule exemptions for children's data are not modelled, including those from the s.9(3) restriction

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

- 🔴 P2: The DPO console does not show the grievance reference number, channel, attachments or feedback
- 🔴 P2: A console withdrawal or erasure does not require a grievance reference or written reason

## Erasure, Retention & Legal Holds

Stakeholders: DPO; Operator; Data Processors

- Raise purge requests on erasure, withdrawal, purpose closure or retention expiry, and remind the
  principal before a retention-driven erasure. An erasure also covers purposes resting on data the
  principal gave voluntarily (s.7(a)), as DPDP s.12(1) does
- Let consent expire at the end of each purpose's retention period; the person is told 5 days before
- Assign purges; processors report progress and confirm only their own app's purges
- Record who confirmed a purge and the processor's claimed record count, and optionally flag overdue ones
- Let a processor report a legal obligation to keep data
- Place time-bound legal holds with a written reason; deferred purges resume when the hold ends

⚠ Gaps

- 🔴 P1, decide, then build: No retention-policy editor or 7-year audit floor setting; retention comes from
  the policy and RoPA. First decide which records the 7-year floor applies to
- 🔴 P2, decide with counsel: Whether the CMS erases or pseudonymises its own copies, and how audit records are erased, are open
  legal decisions
- 🔴 P2: Edge cases in erasure (metadata scrub ordering, re-key tokens, de-identify path, legal-hold race,
  grievance attachments) are listed for review; per-principal scope tests are missing
- 🔴 `consent_records` is append-only by the CMS's code, not by a database rule. Add the rule after the decision on
  erasing the CMS's own copies, because that decision changes what the rule must allow

## Breach Management

Stakeholders: DPO

- Report a breach, with configurable breach types
- Notify affected principals, entered inline or bulk-uploaded by CSV
- Track the principal and Board deadlines (72 hours by default) with countdowns and alerts
- Record the Board intimation and its reference
- Download the Information report (interim while open) and the Action report as PDFs

⚠ Gaps

- 🔴 Nature, location, likely impact, mitigation and person responsible are not structured fields
- 🔴 Only one Board milestone is recorded, not initial intimation and detailed report separately
- 🔴 No breach response runbook

## Audit, Evidence & Reporting

Stakeholders: DPO, Auditor, Admin

- Search the append-only, hash-chained audit ledger and verify the chain on demand; a daily job verifies it
- Keep consent records append-only: each change adds a new record linked to the one it replaces, and every
  consent action is also written to the audit ledger
- Generate evidence certificates with a cryptographic trail and attestation (Legal Evidence Center)
- View the DPO and Admin dashboards
- Run background CSV exports: consent, principals, compliance, grievances, audit, parental consent, minor
  guardian audit, notification log, admin logs and RoPA

⚠ Gaps

- 🔴 P2: no restore test that recomputes the audit chain
- 🔴 The audit chain's latest hash is not sent outside the database each day, so a rebuilt chain would not be caught
- 🔴 No job compares active consent records with their audit entries
- 🔴 Consent events reach the audit log about every 2 minutes, not at once, so a crash can lose them
- 🔴 Later: No access report

## Integration & Notifications

Stakeholders: Developers at Data Fiduciaries and Processors; DPO (configuration)

- Use the client REST API, described in an OpenAPI spec, with API keys or principal tokens
- Receive HMAC-signed webhooks for notifications, purges and OTPs, with a delivery log and retry
- Poll for notifications and purge requests as the reconciliation path
- Edit notification message templates
- Follow the guides for chatbot, voice helpline and website integration

⚠ Gaps

- 🔴 New alert texts are English only
- 🔴 P2: Webhooks have no host allow-list, validated-IP-only connection or redirect refusal
- 🔴 Later: Console functions are not fully covered by the OpenAPI spec

## Evaluation & Demonstrations

Stakeholders: Evaluators

- Follow the guided tour: policy configuration, consent verification, system integration, parental consent,
  voice consent (Sarvam AI) and the DPDP Wallet
- Start from sample policies and RoPAs for several sectors in `examples/`

These are illustrations, not production features. The parental consent demo uses a placeholder OTP.

## Security & Operations Gaps

Cross-cutting items that do not belong to one feature area.

| Area | Gap | Mark |
|---|---|---|
| Monitoring | No alerts for bulk reads, repeated audit reads or failed logins; no `/healthz` or job heartbeat | 🔴 P2 |
| Web hardening | Output escaping review, CSV formula injection and strict JSON rejection remain | 🔴 P2 |
| Supply chain | No dependency scan or SBOM | 🔴 P2 |
| Database account | The app uses a database account that can change tables and switch off triggers; the default Docker setup uses `tsi_admin`, which owns the tables | 🔴 |
| Key rotation | `DB_ENCRYPTION_KEY` and `TSI_LOOKUP_SALT` cannot be rotated without re-encrypting | 🔴 |
| Assurance | No external penetration test; several ISMS documents are not written | 🔴 |
