# TSI DPDP CMS - Features

TSI DPDP CMS is a self-hosted, open-source consent management system for India's DPDP Act, 2023. It publishes multilingual notices, captures and validates consent, handles Data Principal rights, erasure and breach intimation, and keeps a tamper-evident audit trail. It serves one Data Fiduciary, or many as isolated tenants.

This document lists what is built, as of release v0.7.1. It is not legal advice. Counsel should confirm the provisions that apply and when they come into force.

## Contents

- [Platform and access](#platform-and-access)
- [Policy, notice and RoPA](#policy-notice-and-ropa)
- [Consent capture and validation](#consent-capture-and-validation)
- [Children's data](#childrens-data)
- [Data Principal rights and grievances](#data-principal-rights-and-grievances)
- [Erasure, retention and legal holds](#erasure-retention-and-legal-holds)
- [Breach management](#breach-management)
- [Audit, evidence and reporting](#audit-evidence-and-reporting)
- [Integration and notifications](#integration-and-notifications)
- [Evaluation and demonstrations](#evaluation-and-demonstrations)

## Platform and access

For: Admin, and the DPO for their own team.

- First-run setup with a one-time setup token.
- Onboard Data Fiduciaries, verify domain ownership through DNS, and deactivate them.
- Register Apps: a fiduciary's systems and its Data Processors. Each App is a website, walk-in desk, mobile app or other system. A website App lists its web addresses.
- Issue, deactivate and revoke API keys, each with its own permission scopes.
- The DPO activates every App before its key works. A deactivated App takes no new consent; withdrawals, erasure and purges continue. Apps connected before an upgrade stay active, marked "not reviewed".
- A website App can use the hosted widget, its own banner through the API, or both. Each is switched on and off separately.
- Four roles: Admin, DPO, Operator and Auditor. The Admin adds DPOs and Auditors; the DPO adds Operators. The Auditor is read-only, and the console shows it so.
- Every DPO, Operator and Auditor is bound to one fiduciary. Refusals are audited as `ACCESS_DENIED`.
- The database also keeps organisations apart (row-level security), where the application connects with its own account, as in production. See [Organisation separation](../guides/production-deployment-guide.md#organisation-separation).
- Two-step sign-in (TOTP), required in production for the Admin, DPO and Auditor. Sessions expire and can be revoked. Logins are rate-limited.
- Account recovery with a Master Recovery Key.
- White-labelling: `BRAND_NAME` rebrands the console, rights portal, tour and report footers.
- Pages load no scripts from other sites. `scripts/sbom.sh` lists what the application and database images contain, and their known vulnerabilities.
- A `/healthz` endpoint for Docker and uptime monitors. It checks the database, the job scheduler and the daily jobs.
- Request bodies must be one JSON object, with each key once and nothing after it. Anything else gets a 400.
- The console and rights portal escape every value they show. Exported CSV values cannot start a spreadsheet formula.

## Policy, notice and RoPA

For: DPO.

- Versioned, multilingual JSON policies. Each purpose has a legal basis, a mandatory flag and a retention period.
- Personas: a list of valid personas per fiduciary, with one live policy per persona. `online_visitor` and `offline_visitor` are built in.
- Legal basis per purpose: consent, legitimate use or legal obligation. A purpose not based on consent is shown for information and offers no choice.
- Legitimate uses (s.7): such a purpose names its clause, 7(a) to 7(i), and why it applies. A version is refused if a purpose has no legal basis, or a non-consent purpose has no clause. A missing reason gets a warning. The RoPA's "Not consent (s.7 register)" filter and CSV export form the legitimate-use register. A change of basis at go-live is audited.
- Required notice content (s.5(1), s.8(9), Rules r.3(c) and r.9): each language says how to withdraw consent, how to complain to the Data Protection Board, and how to reach the DPO. A version cannot go for review without them.
- Replies to grievances and rights requests carry the DPO's contact.
- Publishing: a policy goes live once its RoPA activities are approved, and the previous version is archived. One version is live at a time.
- RoPA: activities are derived from the policy, checked for completeness, approved singly or in bulk, retired, and exported as CSV.
- Purpose closure: a guided flow withdraws consents, revises the policy, publishes and approves. A closed purpose can be reopened. Closing a purpose always erases its data.

## Consent capture and validation

For: Data Principals, through the fiduciary's own applications; fiduciary and processor systems.

- Fetch the active policy and show its notice in the person's language.
- Record consent for all, some or one purpose. Other choices keep their original version and expiry.
- Evidence with every record: how it was captured, the observed address and user agent, what the caller claimed, and the record it replaced.
- Validate consent in real time before processing. Expired, withdrawn or unverified consent is refused.
- Opaque principal IDs: integrations send a customer number or UUID, not an email address or phone number. The CMS stores principal IDs as plain text. With opaque IDs, its records identify no one by themselves.
- Link an anonymous visitor to a signed-in user.
- Preview what a withdrawal will mean, then withdraw.
- Ask everyone again after a policy change, with a reason. Consent checks return `reconsent_needed`, and the fiduciary's webhook gets one `policy_reconsent_required` event per version.
- Link an App to one or more policies and chosen purposes, so it reads and records only those.
- Hosted website widget: one script tag, no backend and no API key. It provides the banner, preference centre and script blocking from the live `online_visitor` policy.
- Google Consent Mode: the DPO maps each purpose to Google's consent types. The web team adds a Tag Manager template, or one tag before the widget.
- A reference banner, preference centre and privacy page for websites with their own backend.
- Anonymous website visitors can be deleted after a DPO-set period without activity: at least 365 days, off by default.
- Consents given before the Act (s.5(2)): the DPO loads them from a CSV file on the Principals page. The file is checked first. Each record is marked as an earlier consent with its original date, and the person is sent the notice. People the CMS already holds are skipped. Retention periods run from the date of loading.

## Children's data

For: fiduciary applications, which record it; the DPO and Auditor, who review it.

- Mark a person as a minor, and record the guardian's verification and its reference.
- A minor's consent is not valid until the guardian is verified.
- With their own sign-in, a child or a person with a lawful guardian can withdraw consent but not give it or ask for erasure.
- Withdrawals, erasures, grievances and rights requests can record the parent or guardian who acted, with an audit export.
- The application, or the DPO with a reason and the person's reference, can mark a child as an adult at 18.
- The guardian's proof is kept only in the verification row, where it can be erased. The audit entry points to that row and does not copy the proof.
- Purposes marked `child_restricted` (tracking, behavioural monitoring or targeted advertising, s.9(3)): a child's "yes" is refused and audited, checks answer `RESTRICTED_FOR_CHILD`, and the RoPA marks them "Not for children".
- The Guardian Consent Audit shows each record as OK, missing a reference, or mismatched, and can be exported.
- A lawful guardian of a person with a disability is recorded apart from age, with the appointing authority and order (s.9(1), r.11). Only the guardian's consent counts while it lasts. The DPO can end it, and the guardian's consent then stops counting.

## Data Principal rights and grievances

For: Data Principals; the DPO; Operators, for the items assigned to them.

- An evaluation rights portal: sign in with a one-time code, view and manage consents and their history.
- Access and correction requests (s.11, s.12), with a reference number, assignment, outcome and optional deadline. The DPO sees where the person's data lives: apps, purposes and RoPA entries. For an access request the CMS drafts the summary of data, use and recipients. The DPO checks it, and the person reads and downloads it in My Rights.
- Erasure requests.
- A withdrawal or erasure by the DPO needs a written reason and the person's grievance or rights request reference. Both go into the audit log with who acted. The DPO can log the person's request there and then, and read its reference out to them.
- Nominations (s.14). Contact details are encrypted, and masked for the DPO.
- Grievances, with a reference number, channel, attachments and feedback on the resolution.
- The DPO assigns, delegates, resolves and escalates grievances.
- The DPO console shows each grievance's reference number, channel, attachments (to download) and the person's feedback. It finds a grievance by reference number.

## Erasure, retention and legal holds

For: DPO; Operators; Data Processors.

- Purge requests are raised on erasure, withdrawal, purpose closure or the end of retention. An erasure also covers purposes resting on data the person gave voluntarily (s.7(a)), as s.12(1) requires.
- Consent expires at the end of each purpose's retention period. The person is told 5 days before.
- Purges are assigned. Each processor reports progress and confirms only its own App's purges.
- Who confirmed each purge, and the processor's record count, are kept. Overdue purges can be flagged.
- A processor can report a legal duty to keep data.
- Time-bound legal holds, with a written reason. Deferred purges resume when the hold ends. A hold placed while a purge is being raised still holds that purge, including the DPO's manual-review entry.
- A person's own erasure is always a full erasure, even for a purpose an older closure set to de-identify.
- The CMS's own records on erasure. Principal IDs are opaque, so the ID stays on consent records, purge requests, grievances, requests and the audit log, as proof of notice, consent and erasure (s.6(10)). Free text and files about the person are cleared: grievance subjects, descriptions, attachments and feedback comments, rights request descriptions and access summaries, nominee details and guardian proof. Open grievances and requests are cleared when they close. Nothing is cleared while a legal hold is active. The CMS clears its own copies at once; it does not wait for the Apps to confirm their purges. Each clearing is audited, with counts only.

## Breach management

For: DPO.

- Each affected person's message says what happened, what it may mean, what is being done, how to stay safe and whom to contact (r.7(1)). The DPO previews it before sending.
- The Board report holds location, impact, cause, who caused it, measures and prevention (r.7(2)). These can be filled in as the investigation goes.
- Report a breach, with configurable breach types.
- Notify the people affected, entered on screen or uploaded as a CSV file.
- Track the deadlines for people and for the Board (72 hours by default), with countdowns and alerts.
- Record the Board intimation and its reference.
- Download the Information report (interim while open) and the Action report as PDFs.

## Audit, evidence and reporting

For: DPO, Auditor and Admin.

- Viewing personal data is logged: who viewed, what they opened, when and the principal ID, for console users and connected systems. A list is one entry. Downloads of exports and breach reports are included. The data itself is not copied into the log.
- A security alert when failed logins pass a threshold in 15 minutes: an audit entry, a log line and a banner on the admin dashboard.
- An append-only, hash-chained audit ledger. Search it, and verify the chain on demand; a daily job also verifies it.
- A daily checkpoint of the ledger, shown to the DPO with a download to keep outside the CMS.
- A nightly check that active consent records and their audit entries agree.
- The audit entry for a consent, withdrawal or erasure is saved together with the record, so a crash cannot lose it.
- The database encryption key can be changed with a script.
- `scripts/verify-audit-chain.sh` recomputes the chain outside the app, from the raw rows, and can show each step. The restore drill runs it on every backup it checks.
- Append-only consent records: each change adds a record linked to the one it replaces, and is also written to the audit ledger. The database refuses changes to them, except the few the CMS makes on purpose.
- Evidence certificates with a cryptographic trail and attestation, from the Legal Evidence Center.
- DPO and Admin dashboards.
- Background CSV exports: consents, principals, compliance, grievances, audit, guardian verifications, guardian consent audit, notification log, admin logs and RoPA.

## Integration and notifications

For: developers at Data Fiduciaries and Processors; the DPO, for configuration.

- A client REST API, described in an OpenAPI spec, used with API keys or principal tokens.
- HMAC-signed webhooks for notifications, purges and one-time codes, with a delivery log and retries.
- Webhooks go only to public HTTPS addresses. Each delivery connects to the address it checked, never follows a redirect, and can be limited to listed hosts (`WEBHOOK_ALLOWED_HOSTS`).
- Polling for notifications and purge requests, as the reconciliation path.
- Editable notification message templates.
- Guides for website, chatbot and voice helpline integration.

## Evaluation and demonstrations

For: evaluators.

- A tour at `/tour`: 18 cards to try each module, in the order of the "in action" video.
- A demo kit for a sample bookshop, Sunrise Books, in `examples/demo/sunrise-books`: the values, files and sample customers the tour and video use.
- Sample policies and RoPAs for several sectors, in `examples/`.
- Illustrations of ideas built on the CMS: voice consent (Sarvam AI) and the DPDP Wallet.

The rights portal and the parental consent page are evaluation aids. The parental consent demo uses a placeholder one-time code.
