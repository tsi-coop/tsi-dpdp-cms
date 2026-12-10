# Release Notes

### v0.6.2

**Upgrading.** Back up, stop the application and apply `db/29_personas.sql`, `db/30_retention_dates.sql`, `db/31_app_purposes.sql`, `db/32_ask_again.sql`, `db/33_widget.sql`, `db/34_visitor_transfer.sql`, `db/35_online_visitor.sql`, `db/36_app_activation.sql`, `db/37_widget_integrations.sql`, `db/38_legal_basis_clause.sql` and `db/39_child_restricted.sql` before you deploy
([steps](docs/guides/production-deployment-guide.md#upgrading-to-v062-from-v061)).

**Scripts have moved:** `backup/` is now `scripts/`. Update cron or systemd entries to `scripts/backup.sh`, and move `backup/backup.env` to `scripts/backup.env`.
`scripts/db-migrate.sh` applies migrations after taking a backup. `scripts/restore.sh --live` now stops the application, backs up the current state, removes anything added since the backup, and leaves the application stopped.

**Website consent widget**
- The banner and preference centre show "Powered by &lt;brand&gt;", using `BRAND_NAME` (default `TSI DPDP CMS`).
- A hosted script, `/widget/v1/consent.js`, gives a website a banner, preference centre and script gating with one tag and no backend. It shows the live policy of the persona `online_visitor`, in full. Example: `examples/integration/website-widget`.
- A new public path, `/api/v1/widget/{app_id}`, lets a browser on a website's listed address read the notice and record an anonymous visitor's choices, with no API key. It answers only for a website App whose widget has been activated.
- **DPO console -> Apps -> Manage** opens a website's first screen, which offers the hosted widget and the website's own banner (its API key) as two routes, each switched on and off separately. **Set up widget** there takes the DPO through the notice, website details (look and cookies to clear, with a downloadable questionnaire for the web team), missing labels, retention, a preview that records nothing, activation and the embed code. The same settings are available at `/api/v1/admin/widget` (new permissions `widget:read` and `widget:write`).
- **Anonymous visitor retention:** the DPO may set a number of days without activity (at least 365; blank, the default, keeps everything). A daily job then deletes those visitors and their consent records for good. Visitors under a legal hold, or tied to a grievance, open rights request or unresolved breach are kept; audit entries stay.
- **Dashboard:** the Data Principals count no longer includes anonymous visitors, which are shown separately.
- The widget serves visitors only. Signed-in users give consent through the website's registration and account pages.
- Client `record_consent` now keeps `switched_off_individually` on a "no" (before, it was dropped).
- Switching a purpose off goes through the same path as `withdraw_consent`. Anonymous visitors are sent no notifications.
- Consent history and the consent export now show the capture mechanism and, for widget records, the web address.
- Behind a reverse proxy, set `TRUSTED_PROXY`, or all visitors count as one address against the widget's limits.
- **Fix:** editing an App on **Admin -> Apps** raised a script error and left its name and Data Fiduciary editable.


**Google Tag Manager and Google Consent Mode for the hosted widget**

Sites that load tags through Google Tag Manager can now have those tags wait for the visitor's consent, without writing code.
- **Upgrading:** `db/37_widget_integrations.sql` is part of the v0.6.2 upgrade (it adds `widget_settings.integrations`; safe to run again; nothing changes for an existing widget until a DPO uses the new step). Deploy the new version.
- **DPO console:** a new **Google tags** step in the widget setup (now seven steps): the DPO ticks which Google consent types each purpose controls, with nothing chosen for them, and sees what Google would be told for Accept all, Reject all and each purpose alone. The Embed code step gives the web team the instructions, the template download and the script lines. The website's first screen shows whether Google tags are set up.
- **Web team:** import the Tag Manager template (`/widget/v1/gtm/dpdp-consent-template.tpl` on the CMS) and add its tag on Consent Initialization, with no change to the website's pages; or add `adapters/google.js` before the widget and the Tag Manager snippet. Each Google tag also needs its consent settings and a Custom Event trigger for `dpdp_consent_update`: see [Google Tag Manager and Google Consent Mode](docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode).
- **API:** `get_widget`, `save_widget` and `preview_widget` carry `integrations`; `get_snippet` returns `google_script`, `google_template_url`, `widget_url` and `adapter_url`; the widget's public `get_config` returns `integrations`. The widget script also accepts `?app_id=` on its address in place of `data-app-id`.
- **Limits:** the widget does not scan for tags or cookies, is not a Google-certified consent management platform, and does not control tags that ignore Consent Mode. The adapter route was checked against a real Tag Manager container: tags stayed silent until the visitor agreed, then fired for the types they allowed. The template route was not: its permissions were written to Google's template format but have not been imported into a real container by us, and it needs an `https` CMS address, so it cannot be tried on `http://localhost`: import it, run its built-in tests and check a tag in Tag Manager's Preview mode before relying on it.

**Legitimate uses (DPDP Act s.7) in policies and the RoPA**

Purposes processed without consent now say which clause of s.7 they rely on and why, and the RoPA registry doubles as the legitimate-use register.
- **Upgrading:** `db/38_legal_basis_clause.sql` adds `ropa_entries.s7_clause` and `ropa_entries.basis_justification` (safe to run again). Activities derived before it fill in when their policy is next published.
- **Policy JSON:** two new purpose fields, `legitimate_use_clause` (one of `7(a)` to `7(i)`) and `legitimate_use_justification` (free text).
- **New versions are checked more strictly.** A version cannot be sent for review if a purpose has no `legal_basis_type`, if a `legitimate_use` or `legal_obligation` purpose has no clause or an unknown one, if a consent purpose gives a clause, or if the type or clause differs between languages. A missing justification is a warning, shown after upload; it does not stop the version. Versions already approved are not checked again: their untyped purposes still rest on consent. A draft saved before this release is checked when it is sent for review.
- **RoPA registry:** shows the clause next to the legal basis and the justification in the details, flags a non-consent activity with no justification, and has a **Not consent (s.7 register)** filter. The CSV export adds "S.7 Clause" and "Basis Justification" columns and follows the legal-basis filter, so the filtered export is the register. The PDF export shows the clause and justification.
- **Audit:** when a version goes live, one `LEGAL_BASIS_CHANGED` event is written for each purpose whose type or clause differs from the version it replaces.
- **Upload:** warnings returned when a policy is uploaded (legal basis, persona and children) are now shown; before, they were dropped.
- **Sample policies and RoPA blueprints** (`examples/`) now give every purpose its type, clause and justification, in every language, and the blueprints list the basis of each purpose. Eight purposes that claimed a legitimate use or legal obligation with no s.7 clause that fits now rest on consent, mandatory where the service needs them: Thirai24 video streaming, analytics and fraud detection; Stratus biometric access and CCTV; Niramaya health records; the website's essential cookies and customer account. Payroll and benefits in the employee samples now rest on 7(i). The examples are illustrations and have not been legally reviewed (`examples/README.md`); the Hindi, Tamil, Telugu and Kannada texts added for the legal basis need a native speaker's review.

**Erasure covers data given voluntarily (DPDP Act s.12(1))**

- An erasure request now also raises purge requests for purposes resting on `legitimate_use_clause` `7(a)` (data the principal gave voluntarily), for the Apps linked to them. Before, it covered only consented purposes. Other s.7 clauses are unchanged. No migration is needed.
- **Integrators:** an App linked to a 7(a) purpose (for example order fulfilment) now receives purge requests for it after an erasure. A purge request is a request: an App that must keep the data (still needed, or kept by law, such as tax records) reports it on the request as usual, and the DPO can place a legal hold.

**The notice says how to withdraw and how to complain to the Board (DPDP Act s.5(1), Rules r.3(c))**

- **Policy JSON:** each language block now carries `withdrawal_info` (how to withdraw consent), `links.withdraw_consent_url` (where; an http or https address, the same in every language) and `board_complaint_info` (that the principal may complain to the Data Protection Board, and how). No migration.
- **New versions:** a draft without them is saved with a warning; the version cannot be sent for review until every language has all three. Versions approved earlier are not checked again and keep working.
- **Where it shows:** the hosted widget's notice shows the withdrawal text with its link and the Board statement; the rights dashboard shows the Board statement on its grievance tab. `get_policy` returns them like the rest of the notice, so Apps can show them on their own screens.
- **Sample policies:** all 13 carry them in every language (illustrative addresses; the Hindi, Tamil, Telugu and Kannada texts need a native speaker's review).
- **Not checked:** that the link works and that withdrawing is as easy as consenting. That depends on each App's screens.

**No tracking or targeted advertising for children (DPDP Act s.9(3))**

- **Upgrading:** `db/39_child_restricted.sql` adds `ropa_entries.child_restricted` (default false; safe to run again).
- **Policy JSON:** a purpose may be marked `"child_restricted": true`: it involves tracking, behavioural monitoring or targeted advertising. Missing means false, so nothing changes until a DPO marks a purpose in a new version. A marked purpose must rest on consent and be marked the same in every language, or the version cannot be sent for review; marking a mandatory purpose gives a warning (a child could then never use the service).
- **Consent:** for a child (stored as a minor, sent with `is_minor: true`, or with a `verification_log_id`), `record_consent` and the wallet refuse a "yes" for a marked purpose, even with a guardian's consent, and audit `CHILD_RESTRICTED_REFUSED`. `validate_consent` answers `consent_granted: false` with `reason: RESTRICTED_FOR_CHILD` for a child, even for a "yes" recorded earlier. Adults are unaffected. No extra database read on `validate_consent`.
- **RoPA registry:** a "Not for children" flag, a "Restricted for children" filter, and a "Restricted For Children" column in the CSV.
- **Widget:** unchanged; it already takes no "yes" from someone recorded as a child.
- **Sample policies:** seven tracking and advertising purposes are marked (Thirai24 personalisation and advertising, Vidya AI recommendations, Apna Mart personalised offers, website marketing and recommendations).
- **Not yet:** the exemptions the Rules make from s.9(3); the CMS does not verify age, and protects only children the application declares.

**Policies and asking again**
- **Legal basis type:** a purpose carries `legal_basis_type` (`consent`, `legitimate_use` or `legal_obligation`), the same in every language. New versions must give it (see *Legitimate uses* above); in a version approved before this release a missing type still means consent. A purpose not based on consent is shown for information, `validate_consent` returns `consent_granted: false` with `reason: NOT_CONSENT_BASED` for it, and linked Apps and the wallet cannot record a choice for it. Existing policies behave as before until the field is added.
- **Sample policies** now carry the type. If you load a new version of one, stop gating processing on `validate_consent` for its legitimate-use and legal-obligation purposes, and start gating it for the purposes that moved to consent.
- **Ask everyone again:** when submitting a version the DPO can ask everyone again, with a reason.
- **What needs an answer:** `get_active_consent` called with an App key now returns `reconsent`. `validate_consent` returns `reconsent_needed` (with `reconsent_why`) for the purpose asked about: a signal only, `consent_granted` is unchanged. When a version that asks anyone to answer again goes live, the fiduciary's `NOTIFICATION` webhook receives one `policy_reconsent_required` event (no principal is named); asking principals again is the fiduciary's job.
- **Widget labels:** policies may carry `widget_labels` per language, ahead of the hosted widget.
- **Wallet fix:** "Provide Consent" could not load a policy's purposes; it now does.

**Apps and purposes**
- **The DPO activates every App (affects all new integrations):** until then, calls with its API key are refused (`403`). A deactivated App takes no new consent; withdrawals, erasure and purge handling keep working. Apps with an active key or widget at the upgrade stay active, marked **not reviewed**. A new App that is not a website or walk-in desk needs a policy and purposes to be activated. A website has two separate switches, its widget and its own banner (the App's API key): the DPO can activate or deactivate either at any time, so a site can move from one approach to the other, or use both. Switching the widget off does not deactivate the App, and activating the widget does not activate its key.
- **App types and web addresses:** the administrator marks each App as website, walk-in desk (`walkin_desk`, for reception and kiosk systems using the `offline_visitor` policy), mobile or other, and lists a website's addresses.
- **Linking:** the DPO links an App to a policy and chosen purposes (**DPO console -> Apps**). Website Apps and visitor policies are not linked. A linked App reads and records only those purposes. An App with no link behaves as before.
- **One ID per persona (affects all integrations):** recording consent is now refused (`409`) when the ID holds a current "yes" under another active policy. Before, the earlier consent was silently switched off.
- **Purge requests** also go to every App linked to the purpose, and for consent under a visitor policy (online or offline) to the App that collected it. **Compliance Enforcement -> Close by App** closes an App's open requests for a purpose in one step, with a note; requests under a legal hold stay open.

**Retention and consent fixes**
- A retention period counted from collection no longer restarts when consent is saved again, another purpose changes, or one purpose is withdrawn. Each purpose now keeps `collected_at` and `changed_at`.
- A RoPA retention period now applies only to its own purpose in its own policy, not to every purpose of the organisation. A RoPA entry created by hand, with no purpose from a policy, no longer sets any purge date.
- Purposes that are overdue and have no purge request are now picked up, however long ago they fell due. Those already overdue at the upgrade are listed under **Compliance Enforcement -> Overdue Retention** and wait for the DPO.
- A purpose that was only ever declined gets no `consent_expiry`.
- Saves for the same principal at the same moment now take turns; before, one could fail or be lost.
- Consent can be recorded under a policy with no English (`en`) block.
- A consent granted from the wallet now keeps the choices it does not mention, as the API does.
- Where an earlier fault (or a shorter RoPA period) left a stored `consent_expiry` later than the due date, the compliance check brings it back to the due date once the purpose has lapsed, so `validate_consent` stops allowing it. For purposes already overdue at the upgrade this happens only when the DPO confirms them. `db/30` itself changes no expiry. Each correction is audited (`CONSENT_EXPIRY_CORRECTED`).

**Personas**
- **Persona list:** each organisation keeps a list of valid personas under **Settings**. It starts with `online_visitor`, `offline_visitor`, `customer`, `employee` and every persona its policies already use. The two visitor personas are built in, cannot be removed, and take a policy of their own; `db/35` renames `visitor` to `online_visitor`.
- **Submitting a policy** is refused if it names no persona, names one that is not on the list, or names one that already belongs to another active policy. Saving a draft only warns. Policies that are already active stay active, including ones that share a persona, and their new versions can still be published.
- **Approving the last activity** of a version no longer makes it live if that would give a persona a second policy; the console says why.
- **`link_user`** is refused (`409`) when the anonymous ID and the account hold consent under different policies. Before, the account's consent was switched off.
- **Sample policies:** `examples/policy/website` has a visitor policy for the persona `online_visitor`. Other samples use their own personas, such as `beneficiary`; add them to the list before submitting.

**Testing**
- `LifecycleSanityDbTest` runs one principal through the whole life of the Apna Mart sample policy with the same calls the console and an App make: upload, review, RoPA publication, going live, App link, consent (with the child and s.7 refusals), validation, withdrawal, erasure, and the purge requests the DPO sees.
- `ExamplePoliciesTest` checks that every sample policy passes the upload and send-for-review checks with no warnings. `NoticeRoutesTest` covers the withdrawal route and Board statement checks. `LegalBasisTest` and `ChildRestrictionTest` cover the new rules; the database tests cover the refusals, the `LEGAL_BASIS_CHANGED` audit and the RoPA columns.

---

### v0.6.1
**Upgrading.** No database migration needed.
- **Docker:** `docker compose pull && docker compose up -d` (or pin `IMAGE_NAME=tsicoop/tsi-dpdp-cms:0.6.1` in `.env` first) pulls the patched image and recreates the container.
- **Binary installs:** rebuild from the `v0.6.1` tag (`mvn package`), add `JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics` to your `.env`, then restart via `server/serve.sh` (it exports everything in `.env`, including this, to the JVM).

**Security**
- Mitigated **CVE-2026-114938** ("Java4Shell"), a heap out-of-bounds write in
  OpenJDK's AVX-512-accelerated Base64 decoder intrinsic. The project's
  Docker base image (`jetty:jdk17`) resolves to Temurin 17.0.21, within the
  publicly reported affected range (17.0.6-17.0.21). `Dockerfile` now sets
  `JAVA_TOOL_OPTIONS="-XX:-UseBASE64Intrinsics"`, forcing the plain-Java
  Base64 fallback regardless of host CPU. This is a runtime mitigation
  pending an upstream JDK patch, not a code change in this application; see
  [docs/security-fixes/5.md](docs/security-fixes/5.md).

---

### v0.6

**Upgrading.** Back up first (`./backup/backup.sh`), then apply `db/18` to `db/28` in order (each is safe to run again; see the
[Production Deployment Guide](docs/guides/production-deployment-guide.md#upgrading-to-v06)). Read "What you will notice on day one"
below before you deploy.

**What you will notice on day one**
- **MFA:** with `TSI_DPDP_CMS_ENV=production`, every ADMIN, DPO and AUDITOR must enrol an authenticator app (TOTP) at their next login. In other environments, enrolment is available and `MFA_ENFORCE=true` applies the production rule.
- **Sessions:** operator sessions now last 8 hours by default (`TOKEN_TTL_MINUTES`), tokens can be revoked, and everyone signs in again after the upgrade. Tokens issued by v0.5 are accepted for at most that lifetime, and not at all once MFA is enforced.
- **Startup checks:** production refuses to start on a placeholder secret (`<<...>>`, `change-me`) or a `JWT_SECRET` shorter than 32 characters. A short `DB_ENCRYPTION_KEY` or `TSI_LOOKUP_SALT` is a warning (they cannot be changed without re-encrypting data).
- **Roles and tenants:** role permissions and own-fiduciary checks are always enforced: a role can call only what it is permitted, and an operator or API credential sees only its own fiduciary's data. Refusals are logged as `ACCESS_DENIED` audit events ([guide](docs/security/access-control-rollout.md)).
- **Consent capture:** a principal can give consent for some purposes only, or for one purpose: `record_consent` changes the purposes it names and keeps the principal's other choices as they were (each kept choice shows where it came from, and its expiry is not renewed). A purpose that was never answered is not consent. An unknown or repeated purpose, or a missing true/false, is refused with 400. A child's consent is accepted before the guardian's verification arrives (it follows, often days later, through `record_parent_consent`): send `is_minor: true` and the CMS records the principal as a minor with verification pending, `validate_consent` refuses the consent (`reason: GUARDIAN_VERIFICATION_PENDING`) until the guardian is verified, and it is noted in the audit log and the Minor Consent Audit. The `CONSENT_CAPTURE_MODE` setting is gone.
- **Deadlines:** none are assumed. `ACCESS_SLA_DAYS`, `CORRECTION_SLA_DAYS` and `PURGE_COMPLETION_SLA_DAYS` are unset, so nothing is shown as overdue until you set them.
- **Client addresses:** behind a reverse proxy, set `TRUSTED_PROXY` to its address so the recorded client address is the real one.
- **Docker:** `docker-compose.yml` now passes all of these settings into the container; leave them blank for the defaults.

**Security**
- **Operator MFA (TOTP):** enrolment with a QR code in every mode, mandatory in production for ADMIN, DPO and AUDITOR, replay-proof codes, lock-out after repeated failures, and revocation of existing sessions on enrolment, password change and deactivation. [Details](docs/security/access-control-rollout.md)
- **Roles and permissions:** a `roles` table and a permission check on every operator function, plus a new read-only AUDITOR role. Tenant binding: a DPO, OPERATOR or AUDITOR acts only on their own fiduciary.
- **Cross-tenant access closed:** an audit of every request that takes a record id found nine places where a caller could read or change another fiduciary's records (for example purge requests, grievances, consent records). All are fixed and tested, for operators, API keys and principals alike. [Audit](docs/security/by-id-audit.md)
- **Audit ledger:** the audit trail is now append-only (the database refuses updates, deletes and truncation), each row's hash covers every stored column, and a daily job verifies the chain and records the result. A failing audit entry can no longer block other entries, and failed logins are queued instead of written inline.
- **Policy cache:** a published, withdrawn or archived policy is seen by every instance within 30 seconds (`POLICY_CACHE_TTL_SECONDS`).
- **Client address:** `X-Forwarded-For` is believed only from `TRUSTED_PROXY` and read from the right, so a client cannot choose its own recorded address.
- **Purge confirmation:** an API key can confirm only a purge assigned to its own app; who confirmed it is taken from the credential; completed and cancelled purges are final. Cancelling a purge and placing a legal hold are the DPO's decisions: a processor (or operator) that sends `LEGAL_HOLD_APPLIED` is now **reporting a legal obligation to keep the data**, which is recorded with its explanation, shown to the DPO and notified, but does not change or suspend the purge (v0.5 let a key set the status directly). `erasure_request` through an API key now needs an existing consent record (404 otherwise).
- **Principal ID protection:** a documented approach, not a code change: send opaque IDs (not email or phone) and encrypt the database disk and backups. See [Key management](docs/security/KEY_MANAGEMENT.md) and [Log and record retention](docs/security/LOG_RETENTION.md).

**Features**
- **Consent evidence:** each consent records how it was captured (portal, API integration or wallet), the observed user agent and address, what the calling system claimed, and which earlier record it replaced. Explicit-choice and minor rules are checked per `CONSENT_CAPTURE_MODE`. [Details](docs/security/consent-capture.md)
- **Grievances:** channel, reference number (`GRV-year-nnnnnn`), link to a consent record, principal feedback and validated attachments.
- **Access and correction requests (DPDP s.11, s.12):** new Rights Requests screen for the DPO and a My Rights section in the portal, with assignment, outcome notes and optional deadlines. The CMS tracks the request and holds no personal data values. [Details](docs/security/rights-requests.md)
- **Nominations (s.14):** principals can nominate a person; stored encrypted, masked for the DPO, no access granted. [Details](docs/security/nominations-and-purpose-lifecycle.md)
- **Approving RoPA activities:** the policy review popup has a **Publish all** button, and the ROPA page has **Approve all** per policy, **Approve** on each activity and an approve button in the activity details. Each activity is still checked on its own: incomplete ones are listed and left for you. The policy goes live when all its activities are approved.
- **First run:** a fresh installation with no administrator sends the login page to the admin setup screen instead of the login form.
- **Console navigation:** the DPO menu says **Rights**. Compliance Enforcement is one screen with tabs (Search & Filter, Legal Holds, Webhook Deliveries, Jobs); the old Webhook Deliveries page redirects there. The consent review page (Principals) shows the principal's nominee, with a masked contact.
- **Purpose lifecycle:** the DPO can close a purpose (consents are withdrawn, new grants refused) and reopen it, from the ROPA page. **Close purpose** opens a guided flow (Close, Revise policy, Publish, Approve, Done): it previews the policy without the purpose, drafts it as the next version, publishes it for review and approves its RoPA activities, so the closure ends with a live policy that no longer lists the purpose. Closing always means erase. New purposes are added by publishing a policy version, not from the ROPA page. Publishing a new version no longer conflicts with the active one: when its RoPA activities are approved it goes live and the old version is archived, and the database allows only one live version of a policy (`db/28`). The portal shows the consequences of a withdrawal before it is made.
- **Erasure reminder:** the reminder to the principal before a retention-driven erasure now also covers erasure driven by the RoPA retention period (it used to cover only a consent's own expiry), using the same due date as the erasure itself.
- **Legal holds:** time-bound, with a written reason; purges for the principal are deferred and resume automatically when the hold ends. [Details](docs/security/erasure-retention-breach.md)
- **Purge evidence:** the Compliance screen shows who confirmed a purge and when, the record count the processor claims (not verified), an "Overdue" tag when a deadline is set, and the purge's `action`.
- **Breach reports:** two PDFs per incident. The **Information report** (what happened, severity, extent, interim notice while open) and the **Action report** (Board and principal deadlines, principals notified, steps taken, resolution), downloadable from the breach list (icons, for contained or resolved incidents), the incident dialog, and the Board intimation section, so the PDF can be handed to the Board when recording the intimation. The Information report can still be downloaded while a breach is open (marked as an interim report), since the Board's detailed report is due within 72 hours.
- **Breach intimation to the Board:** the Board deadline is tracked from the moment a breach is reported, the DPO records when the Board was informed and its reference, and the DPO is alerted once when it is near and once when it is missed. The dashboard shows both clocks.
- **Evaluation portal:** the Rights portal now says it is for implementers to evaluate the consent lifecycle, not for data principals, and its login accepts any principal ID in every OTP mode.

**Documentation**
- The OpenAPI spec (API 1.1.0) now lists the rights, nomination, closed-purpose, grievance-attachment and withdrawal-implication functions and the new purge rules. The pre-rendered viewer `docs/api/index.html` must be rebuilt (see the release checklist).
- The regression suite has 26 new v0.6 cases (section 10), each mapped to the JUnit class that runs it.
- New: [Key management](docs/security/KEY_MANAGEMENT.md), [Log and record retention](docs/security/LOG_RETENTION.md), and one guide per area under `docs/security/`.
- The integration guides now recommend **opaque principal IDs** and show them in every example ([Choosing the principal ID](docs/guides/system-integration-guide.md#choosing-the-principal-id)).
- `tests/README.md` explains the database tests (they skip without a database) and how to run them in each mode.

**Bug Fixes**
- A date-only `consent_expiry` (for example `2027-01-31`) no longer causes an error in consent validation or the retention engine; a purpose with no expiry no longer inherits the previous purpose's expiry.
- A correct password followed by the MFA step no longer counts as a failed login attempt.
- A fiduciary with no stored notification template now receives the built-in text instead of a blank notice.
- `link_user` can no longer overwrite a stored MINOR with a declared ADULT.

**Not in this release**
- Re-consent when a policy changes, a retention-policy editor, custom role management, and erasure or pseudonymisation of the CMS's own consent and audit records (a legal decision). Principal IDs are not encrypted or hashed in the database; see [gaps](docs/plan/gaps.md) for the opt-in hardening item.
- Notification texts for the new alerts are English only.

---

### v0.5.4
**Standards**
- The application version now lives in one place, `pom.xml`, and is stamped into the evidence certificate (software name and version in its signed system metadata, shown on the Legal page), breach report PDFs, ROPA and job CSV exports (`X-TSI-Generated-By` header), and the startup log; where `BRAND_NAME` is set, those artifacts carry the brand name.

**Security**
- Added production guards: with `TSI_DPDP_CMS_ENV=production` the Rights Portal refuses `DUMMY_OTP` logins (organisations still on it must be switched to `EMAIL_OTP`/`MOBILE_OTP` first), an unset or unrecognised `TSI_DPDP_CMS_ENV` now logs a startup warning, and evidence certificates signed with the transient (non-production) key are marked "non-production, unverifiable" in their signed data, attestation and Legal page.

**Features**
- Added a breach notification deadline: each new breach gets detection time + 72 hours (DPO-configurable down to 1 hour under Settings), shown as a countdown with an overdue state on the DPO Dashboard and the Breach page; the clock stops when the incident leaves `OPEN`, there are no push notifications, and breaches reported before the upgrade show as "not tracked" - run `db/15_breach_deadline.sql` on upgrade.
- Webhook deliveries are now tracked and retried: each NOTIFICATION/PURGE event is recorded, a failed delivery is retried with backoff (1m, 5m, 30m, 2h, 12h; 6 attempts in all), and one that still fails shows in a new Webhook Deliveries screen reached from Compliance Enforcement, with a failed-count badge on its button and a Back link (newest first, 30 per page, filterable by Failed / Retrying / Delivered) where the DPO can inspect and retry it; each event now carries a `delivery_id` (also `X-TSI-Delivery-Id`) for de-duplication, OTP webhooks stay single-attempt and unstored, and polling remains the safety net - run `db/16_webhook_deliveries.sql` on upgrade.

- Compliance Enforcement now flags purge requests that are still `PURGE_INITIATED` 24 hours after they were raised with a "Not picked up" tag, and has a matching status filter, so a polling app that has stopped collecting purge requests is visible to the DPO (display only: no alerts, no new API)
- Added a Notification Log: each notification now saves the message text that was sent (templates can be edited later) and, for breaches, which breach it belongs to. The Breach detail shows the message sent and every principal notified with notified/read times (with a CSV download), and Reports has a new **Notification Log** export covering all notification types (one day per export, to keep it light on the system). Notifications and breaches from before the upgrade have no saved message or read status - run `db/17_notification_log.sql` on upgrade. "Notified" means the CMS created the notification; delivery to the person is up to your application
- Added a minor-consent audit: for principals flagged `MINOR`, a new panel on the Principals page and a "Minor Guardian Audit" CSV export on the Reports page show which consent records have no guardian verification reference or one that doesn't belong to that child; it checks the reference only, not ages, and changes nothing for applications (see the new [Parental Consent Guide](docs/guides/parental-consent-guide.md)).
- Added a `PURGE_CANCELLED` erasure status for requests withdrawn before the purge runs: the DPO sets it on the Compliance page, it is excluded from the DPO Dashboard's pending purge count, a cancelled request no longer matches the `PURGE_INITIATED` filter that Apps poll, and a status webhook is sent so an App that already has the request knows not to purge (see the [System Integration Guide](docs/guides/system-integration-guide.md#9-confirming-purge-status)).
- Added backup and restore scripts for Docker deployments (`backup/`): `backup.sh` takes a database dump and a reports-volume archive, with an optional AES-256-encrypted bundle of `.env` and the signing keystore, and `restore.sh` verifies a backup in a throwaway database without touching the live system or restores it live; nothing is scheduled for you, so add your own cron entry (see the new [Backup and Restore Guide](docs/guides/backup-and-restore-guide.md)). The Production Deployment Guide also now covers enabling SSL on the bundled Postgres, which `TSI_DPDP_CMS_ENV=production` requires.

**Bug Fixes**
- Fixed `server/serve.sh` (non-Docker Linux installs) not passing `JWT_SECRET`, `DB_ENCRYPTION_KEY`, `TSI_LOOKUP_SALT` and `TSI_BOOTSTRAP_TOKEN` from `.env` to the JVM, which broke login and the first-run admin setup; `server/.example` now includes `TSI_BOOTSTRAP_TOKEN`.
- Fixed the Admin Dashboard "failed purges" count always showing 0 (it counted a status that is never written; it now counts `PURGE_FAILED`), and the Compliance page status filter missing `FAILED`.
- Fixed the DPO Legal page failing on any host or port other than `localhost:8080` (it hardcoded that address instead of using the page's own origin).
- Fixed consent records being stored with a blank policy version: `record_consent` now stamps the active version (rejecting a mismatched `policy_version` with `409`), `create_policy` requires a `version`, the evidence certificate lists the policy and version, and existing policies are migrated by `db/14_policy_version_backfill.sql` - run it once on upgrade.

---

### v0.5.3
**Security**
- Fixed the API dispatcher validating the request payload against its JSON schema *before* checking authentication. An unauthenticated caller who sent a valid `_func` with required fields omitted received a `400` naming every missing field (e.g. `required property 'fiduciary_id' not found`), letting them map the internal parameter schema of the admin and DPO APIs (job, API key, operator, ROPA and others) without credentials. Authentication now runs first: a missing or invalid token returns `401` with no field names, and payload validation only happens for authenticated callers (or for the few functions that are unauthenticated by design). The same ordering is applied to the client API. Affects v0.5.2 and earlier - the v0.5.1 console and bootstrap fixes did not change this ordering. Tracked as CVE-2026-108810 (Low). Reported by VulDB: [API Parameter Schema Enumerable Without Authentication](docs/security-fixes/4.md).


**Bug Fixes**
- Fixed the audit log silently stopping after a failed console login. A failed login (wrong password, unknown user, or inactive account) queued its audit event without a fiduciary, which made the whole batch fail the hash step; the failed batch was re-queued on every flush, so no audit event - including later successful ones - was ever written until the application restarted. Failed logins are now recorded against the system fiduciary, and any audit event with a missing fiduciary or user is defaulted rather than blocking the queue.

---

### v0.5.2
**Testing**
- Added a runnable [Apache JMeter](https://jmeter.apache.org/) load test (`tests/`) covering the full consent lifecycle against the client API: notice/policy retrieval, consent capture, processing validation (`validate_consent`), rights/dashboard reads, withdrawal/erasure, grievances, purge polling, and the full guardian OTP login round trip. Concurrency defaults are sized against the real `HikariCP` connection-pool ceiling (`maximumPoolSize=15`) rather than round numbers, and the OTP-login stage doubles as the direct verification tool for this release's rate-limiting fix (see below) - see [`tests/load-testing-plan.md`](tests/load-testing-plan.md) for methodology and [`tests/README.md`](tests/README.md) for a quick-start.
- Added [`tests/regression-test-cases.md`](tests/regression-test-cases.md), a living regression suite covering the console, rights portal, client/public API, webhooks, and the purge lifecycle - intended to be run (and extended) before every release, not just this one. 40 of its 84 cases are already verified against this release; the rest are documented as open, each tagged with exactly what it still needs (a browser walkthrough, a different instance state, or a live webhook endpoint).

**Standards**

A gap review against `main` surfaced several standards gaps, addressed this release:

- Added `CONTRIBUTING.md` and `SECURITY.md`, formalizing the contribution and vulnerability-disclosure process already described informally in the README.
- Removed the unused, unreferenced AWS KMS dependency (`KmsService.java`, `software.amazon.awssdk:kms`) - production key management has only ever run through `DB_ENCRYPTION_KEY`.
- Documented the Voice Consent Gateway tour feature's third-party data flow to Sarvam AI in the [Implementation Guide](docs/guides/implementation-guide.md) - only the notice text goes to Sarvam AI for speech synthesis; the principal's spoken reply is transcribed entirely client-side and never leaves the browser.
- Added ARIA roles, live regions, keyboard focus management (including a proper modal focus trap), semantic form labels, and WCAG-AA color contrast fixes to the Data Principal rights portal (`web/rights`). The operator console (`web/console`) still needs the same pass and remains open.
- Closed a real, exploitable gap: the principal OTP request **and verification** endpoints (`request_principal_otp`, `principal_login`) had no rate limiting at all - not just the send step originally flagged, but the actual OTP-verification step, making it brute-forceable within its 5-minute TTL. Both now enforce a per-target limit (the real defense, independent of source IP) plus a generous per-IP secondary limit sized for shared/NAT'd principal traffic; the first-run bootstrap endpoint is similarly rate-limited.
- Published [`docs/api/openapi.yaml`](docs/api/openapi.yaml), an OpenAPI 3.0 spec for the client API, verified directly against source (not just the existing guides) and linked from the [System Integration Guide](docs/guides/system-integration-guide.md). A static viewer is included at `docs/api/index.html`.

**Bug Fixes**
- Fixed the client API returning a `500 Internal Server Error` (leaking an internal exception message) instead of a clean `401` when `X-API-Key` was present but not a valid UUID - the key lookup now fails closed on a malformed key instead of throwing.
- Fixed every "invalid or missing API key" rejection on the client API sending two concatenated JSON objects in a single response body instead of one - a malformed-looking response on the most common auth-failure path for any client with a strict JSON parser.

---

### v0.5.1
**Security**
- Fixed all 17 admin and DPO console pages being served to any HTTP client with no server-side login check - the client-side JavaScript redirect wasn't backed by a server-side gate, so a plain `curl` request received the full page source (internal API endpoints, function names, request schemas) with no credentials. Console pages now require a valid server-side session, set via a new login cookie kept separate from the existing API bearer token. Reported by VulDB: [Client-Side-Only Authentication Allows Complete Bypass](docs/security-fixes/1.md), [Missing Authentication on All Admin and DPO Console Pages](docs/security-fixes/3.md).
- Fixed the first-run Super-Admin setup endpoint (`/api/v1/bootstrap/setup`) accepting unauthenticated requests indefinitely - a fresh or reset deployment could have its admin account claimed by whoever reached the endpoint first. Setup now requires a deployment-configured `TSI_BOOTSTRAP_TOKEN` (see the [README](README.md#installation)), and directory listing on the setup path, which disclosed its existence, is disabled. Reported by VulDB: [Unauthenticated Super-Admin Bootstrap Endpoint](docs/security-fixes/2.md).

---

### v0.5.0
**Admin Console - Data Fiduciary Domain Validation**
- Consent Managers can now optionally prove a Data Fiduciary's control of its domain via a standalone "Verify DNS" action on the Fiduciaries list (shown only while validation is outstanding, separate from Edit) that runs a live DNS TXT lookup and shows the resulting PENDING/VALIDATED/FAILED status in a new Validation column - purely an opt-in credibility signal for the CM-DF relationship, it does not gate fiduciary activation, API key issuance, or consent/erasure traffic.
- The admin sidebar has also been reordered so API Keys appears above CMS Users.

**Breach Notification**
- The "Affected Purpose" selector on the Report Breach form now lists purposes grouped under each of a Fiduciary's active policies, instead of only the first one - Consent Managers running more than one active policy (e.g. per app or jurisdiction) can now select any of their purposes. Affected-principal resolution is scoped to the selected policy, so a purpose ID reused across two different policies can no longer sweep in the wrong principals.


**Bug Fixes**
- Fixed the DPO Console left navigation not scrolling on 5 of 12 pages (Dashboard, Legal, Reports, ROPA, Team) when the menu was taller than the viewport.

**Security**
- Fixed two unauthenticated-access paths: a first-run "bootstrap" route that unintentionally accepted requests for every API service (not just initial setup), and a job-download route that skipped the login check entirely.
- Fixed a broad set of cross-tenant authorization gaps across the admin and DPO console APIs (Fiduciaries, API Keys, Apps, Policies, Notifications, Legal evidence certificates, Consent, Grievances, Breach reports, ROPA, Compliance/purge requests, and the DPO dashboard) where a logged-in Operator or DPO could read or modify another Fiduciary's data if they knew or supplied that Fiduciary's ID. Cross-tenant job/report downloads (including data exports) are closed the same way.
- Fixed several stored-XSS gaps in the admin and DPO consoles where a data principal's grievance submission, a login identifier, or fiduciary/app-authored text could inject a script into a staff member's browser session.
- Fiduciary-configured webhook URLs (for purge/notification/OTP delivery) are now validated to reject internal/private network addresses, closing a server-side request forgery (SSRF) path.
- Added rate limiting to the account-recovery flow (password reset and recovery-key verification), matching the existing protection on the login form.


---

### v0.4.9
**DPDP Wallet**
- Data Principals can now give first-time consent directly from the wallet, not just view and revoke existing consent - the wallet shows the fiduciary's policy title and applicable personas even before any consent record exists, and offers to collect consent for that policy's purposes.
- Fixed wallet-initiated revocations showing as "Active" instead of "Withdrawn" in the Rights Portal consent history - revoking consent from the wallet now records the same canonical withdrawal status as revoking it from the portal itself.

**Rights Portal - Multi-Persona Login**
- Fiduciaries serving more than one type of Data Principal under a single login (e.g. Employee and Patient, or Employee and Borrower) can now ask principals to declare "logging in as a..." before credentials are collected, based on the personas declared in the fiduciary's active policies.
- Added example policies illustrating this: an Employee policy alongside the existing Patient/Borrower/Customer policies for several sample fiduciaries.

**Policy Schema**
- Policy content must now declare a `language` code and a non-empty `security_measures` summary, and retention duration must be a positive number - catches incomplete DPDP disclosures at upload time instead of later during ROPA review.

**Bug Fixes**
- Rights Portal no longer hardcodes `localhost:8080` as its API base URL; it now derives the base URL from the page's own origin, so the portal works correctly wherever it's deployed.

**Examples & Documentation**
- Added a healthcare NGO example (The Banyan) with a sample patient consent policy and ROPA.

---

### v0.4.8
**DPO Console**
- Policy list now links to "View ROPA" instead of "View Policy" - the old link surfaced raw policy JSON; ROPA already presents the same content in readable form.
- Audit log entries for consent capture now record the policy ID and version alongside the consent payload, not just the raw data.
- Principals screen now shows a "Recent Principals" list by default instead of opening to an empty search box.
- Navigation reordered into a clearer workflow: setup (Policies, ROPA), principal-facing operations (Principals, Compliance, Grievances, Breach), oversight (Audit, Legal, Reports), and administration (Team, Settings).

**Operator Role - Delegated Compliance & Grievance Closure**
- DPOs can now delegate grievance and purge/compliance closure work to Operators from a new Team screen, scoped to only the items assigned to them.
- Operators cannot author policies, manage webhooks/notification templates, or change other system settings.

**Breach Notification**
- New Breach Notification module: report a breach, notify every affected Data Principal, and generate a Data Protection Board-ready PDF report.
- Affected principals can now also be supplied via a single-column CSV upload, in addition to the existing text box; large lists are processed in the background by the Job Manager instead of on the request thread.

**Rights Portal (Data Principal Dashboard)**
- The "preferences saved" confirmation now also appears at the bottom of the page next to the Save button, not only at the top.
- New "Rights Management App" settings: DPOs can choose Dummy/Email/Mobile OTP for portal login (with a configurable delivery webhook and message), and enable or disable the PCA QR code feature.

**Webhooks & Developer Integrations**
- New webhook support for Notification and Purge events: signed (HMAC-SHA256), per-fiduciary configurable delivery URL, as an alternative to polling.
- New `NotificationListener.java` example: a polling client demonstrating how to consume the Notification API.
- New `PurgeHandler.java` example: an interactive client demonstrating how to acknowledge purge requests.
- New consent lifecycle example script for developers, exercising capture, withdrawal, and erasure end-to-end against a running instance.

**Reliability**
- Nightly compliance enforcement jobs are now claimed atomically across app instances and automatically catch up if a run was missed (e.g. the app was down at midnight), instead of relying on an in-memory flag that could double-schedule or silently skip a day.
- Legal Evidence Module: certificate generation is now restricted to DPO/Admin (delegated Operators cannot generate evidence certificates), plus minor wording fixes.

---

### v0.4.7
**Bug Fixes**
- Fixed the Compliance Enforcement Service (CES) skipping enforcement for consent records with no linked app - `getAppIdsByPurpose` now excludes rows where `app_id` is null so purpose-level enforcement runs are no longer silently dropped, and restored the default `BRAND_NAME` in `docker-compose.yml` to "TSI DPDP CMS".
- The Background Enforcement Jobs popup on the Compliance Enforcement screen now shows only the most recent 10 jobs instead of up to 20.

---

### v0.4.6
**Bug Fixes**
- Fixed the DPO Dashboard not being scoped to the logged-in DPO's fiduciary - the metric tiles (active policies, consents, data principals, purge requests, grievances, ROPA counts) and the pending grievances queue now filter by the current fiduciary instead of showing figures across all fiduciaries.
- Fixed Data Principals being unable to interact with multiple Data Fiduciaries - `data_principal` now keys on the composite (`user_id`, `fiduciary_id`) instead of `user_id` alone, so the same principal ID can hold separate consent records per fiduciary. The Consent Enforcement Service now also looks up each principal's most recent consent scoped to the correct fiduciary. Existing deployments should run `db/05_fix_data_principal_pk.sql` to migrate the schema.

---

### v0.4.5
**Partner White-Labeling (Brand Name Configuration)**
- Operators can now set a single environment variable - `BRAND_NAME` - at deployment time to replace "TSI DPDP CMS" with their own brand across every user-facing surface: console login and navigation, the Data Principal rights portal, the evaluator tour, and generated report footers.
- The brand string is capped at 12 characters (matching the length of "TSI DPDP CMS") to guarantee a consistent, overflow-free layout in all UI chrome without any redesign - every layout that works today provably works for any compliant partner name.

---

### v0.4.4
**User Rights Management**
- Replaced the separate Consent Collector, Consent Verifier, and User Dashboard tour entries with a single "User Rights Management" video guide for the Authenticated Principal, covering notice & capture, purpose-limited verification, and exercise of rights: view artifacts, withdraw, and grievances.

**Bug Fixes**
- Fixed erasure requests not generating compliance enforcement (purge request) records - removed an overly strict expiry gate that blocked immediate enforcement, and ensured principals are registered for the compliance batch job as soon as they give or withdraw consent.
- Fixed silent loss of compliance visibility when a purpose has no linked data processor - erasure requests and retention/consent expiries for such purposes now create a DPO-visible compliance record flagged for manual review, and the Compliance console and exports no longer hide these records.
- Fixed inflated consent counts in ROPA reporting - "Withdrawn Consent Count" on the ROPA export and the row totals in the ROPA Report (Reports section) were counting every historical consent record revision instead of each principal's current decision, overstating figures by roughly 2-3x; both now show accurate, current-state counts.

---

### v0.4.3
**Policy Publish - Two-Step Wizard**
- **Single popup, no page hops:** Creating and activating a policy is now a two-step wizard entirely within the policy popup. Step 1 uploads the JSON and sets the policy ID; clicking "Next →" derives ROPA entries in the background and transitions directly to Step 2, with no separate Publish button and no redirect to the ROPA screen.
- **Inline ROPA review:** The derived ROPA entries appear in Step 2 of the same popup. DPOs can open each entry's detail view (with the DPDP completeness checklist) and publish it without leaving the modal. The policy becomes ACTIVE once all entries are published.
- **ROPA screen is now monitoring-only:** The ROPA Registry screen retains its full view, filter, and export (CSV/PDF) capabilities but no longer exposes a Publish action. All ROPA publishing now happens through the policy wizard, keeping the two workflows clearly separated.
- **Existing Under Review policies:** Policies already sitting in "Under Review" show a "Review ROPA" button that opens the popup directly at Step 2, so in-flight work is not disrupted.

---

### v0.4.2
**Policy Publishing & ROPA Usability**
- **Clearer publish flow:** The policy publish confirmation now accurately describes what happens - the policy enters ROPA review, not immediate activation - so DPOs are not surprised when the status shows "Under Review".
- **Next-step prompt after publish:** After submitting a policy for ROPA review, the DPO is offered a direct jump to the ROPA screen to validate and publish the auto-derived entries, removing the need to navigate there manually.
- **Review ROPA action on policy rows:** Policies sitting in "Under Review" now show a "Review ROPA" link in the actions column, making it easy to return to the ROPA screen on subsequent visits without hunting through the nav.

---

### v0.4.1
**Legal Module & Audit Reliability**
- **Fixed Consent Trace Missing:** Resolved a critical bug where the Legal Module evidence trail was empty due to mismatches between pseudonymised User IDs and query parameters.

---

### v0.4
This release focuses on compliance readiness and platform hardening.

**Records of Processing Activities (ROPA)**
- DPOs can now maintain a structured register of every data processing activity across all apps and fiduciaries, all in one place.
- ROPA entries are auto-populated from published consent policies so DPOs review and approve rather than write from scratch.
- A completeness checker flags missing fields (legal basis, retention period, data categories) before a regulator does.
- Full ROPA report can be exported as CSV/PDF in minutes, no manual assembly from multiple tables.
- Every ROPA entry is versioned and written into the tamper-evident audit trail.

**Security Hardening**
- JWT signing key is now loaded from an environment variable so active sessions survive server restarts.
- API keys are now stored using bcrypt hashing, the same approach used for operator passwords, instead of a plain-text prefix.
- Fixed a privilege escalation vulnerability where any authenticated user could create an ADMIN account.
- Fixed SQL injection risks in the compliance enforcement service and job service.
- Fixed a path traversal vulnerability in the job file download endpoint; the endpoint now requires authentication.
- Fixed the audit log hash-chaining that was silently failing due to a missing database column; the tamper-evident trail is now fully functional.
- Wallet sync tokens are now signature-verified; previously any string with the correct prefix was accepted.

---

### v0.3
This release added two new ways for Data Principals to interact with the system - through their voice and through a legally admissible evidence trail.

**Voice Consent Gateway** *(Sarvam AI integration)*
- Data Principals can now give or withdraw consent through a voice interface, no typing required.
- Uses Sarvam AI's text-to-speech and speech-to-text to read out the consent notice and capture a spoken affirmation in the user's own language.
- Designed for inclusion: reaches users who are not comfortable with forms or screens.

**Legal Evidence Module**
- Audit trails can now be crystallised into a cryptographically signed digital evidence artifact that meets the requirements of BSA Section 62 (court-admissible electronic records).
- DPOs can generate a certificate-backed evidence package for regulatory submissions or litigation without any manual paperwork.
- A sample evidence certificate is available in the repository for reference.

---

### v0.2
This release strengthened the trust framework, making consent verifiable by parents and audit trails admissible in court.

**Verifiable Parental Consent**
- Implements Section 9 of the DPDP Act: consent for Data Principals under 18 must be obtained from a verifiable guardian.
- Guardian identity is confirmed via OTP; the resulting consent artifact carries a cryptographic link to the parent's identity.
- Full end-to-end demo available in the interactive tour.

**Legal Module (early access)**
- Introduced the foundation for converting audit logs into non-repudiated, immutable digital evidence, expanded further in v0.3.

---

### v0.1
The first public release. Covered the full consent lifecycle from policy setup to enforcement and reporting.

**Admin Console**
- Onboard Data Fiduciaries and link their Apps through a single administrative interface.
- Manage operators, roles, and API keys with role-based access control (RBAC).
- Full audit log of all admin and DPO actions.

**Policy Management**
- Create, publish, archive, and version consent policies.
- Supports multilingual policies, the same policy can be served in multiple Indian languages.
- Validates purpose IDs for uniqueness within a fiduciary.

**Consent Collection (CES)**
- Consent notice is presented to the Data Principal with all required disclosures.
- Consent is captured and stored as a verifiable artifact.
- Works out of the box via an embeddable flow or API.

**Consent Verification**
- Real-time API for Data Processors to check whether a specific Principal has given consent for a specific purpose before processing.

**User Dashboard**
- Data Principals can view all their consent artifacts, withdraw consent, and submit grievances, all from one screen.
- Download a Portable Consent Artifact (PCA) for use with a DPDP Wallet.

**Compliance Enforcement Service**
- Automated jobs enforce retention periods: data is flagged and purged when the consent expires or is withdrawn.
- DPO can run compliance checks for individual Data Principals or across the full dataset.
- Visual compliance tracker in the DPO console.

**DPO Console**
- Comprehensive dashboard for the Data Protection Officer: manage policies, view principals, handle erasure requests, review grievances, and download audit reports.
- Supports erasure requests initiated by the DPO on behalf of a Principal.

**Password Recovery**
- Break-glass account recovery using secure Master Recovery Keys, no email dependency.

**Reports & Data Export**
- Export compliance reports and consent records as downloadable files; exports are persisted so they survive container restarts.

**Docker & Binary Install**
- Full Docker Compose setup for evaluators: one command to start.
- Binary release for direct server deployment without Docker.

---
