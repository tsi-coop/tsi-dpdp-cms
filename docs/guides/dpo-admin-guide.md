# DPO and Admin Guide

Document version: 1.0
Audience: platform administrators and Data Protection Officers (DPOs) who set up and run TSI DPDP CMS.

How to set up an organisation, test it and run it day to day. To write your RoPA and policy, see the [Implementation Guide](implementation-guide.md).

## 1. Set up an organisation

Video: [set up, from TSI DPDP CMS in action](https://youtu.be/9M1tdKYvz3M?t=23).

Each organisation is a Data Fiduciary. Add one for your own organisation, or one for each client you serve. There is no mode to switch.

All of this is done in the console. The client API has no call for it.

| Step | Who | What to do |
|---|---|---|
| 1. First Admin | System administrator | Open `/console/setup/init.html`. Enter the setup token (`TSI_BOOTSTRAP_TOKEN`) and create the account. It works only until the first Admin exists. |
| 2. Recovery key | Admin | Under CMS Users, click Recovery Key. Copy it and keep it safe. It is shown once, and it resets a forgotten password. |
| 3. Fiduciary | Admin | Under Fiduciaries, add the organisation: legal name, contact email, primary domain and CMS hostname. |
| 4. Domain check | Admin | Give the TXT record shown to the organisation's IT team, then click Verify DNS. |
| 5. Users | Admin | Under CMS Users, add the DPO and, if needed, an Auditor. Choose the fiduciary for each. |
| 6. Operators | DPO | Under Team, add the people who handle requests. |
| 7. Settings | DPO | See section 2. |

Note: the domain check records whether the TXT record was found. Nothing else in the CMS waits for it.

### Roles

| Role | What they can do |
|---|---|
| Admin | Runs the platform: fiduciaries, users, Apps and API keys. Not tied to one fiduciary. |
| DPO | Runs one fiduciary: policies, RoPA, settings, requests, breaches. |
| Operator | Handles the work given to them, for one fiduciary. |
| Auditor | Reads one fiduciary's records and changes nothing. |

Every Admin, DPO and Auditor must set up an authenticator app (MFA) on a production install. See [Access control](../security/access-control-rollout.md).

### Serving more than one organisation

| Separate for each fiduciary | Shared by all |
|---|---|
| DPO, Operators and Auditor | Admin accounts |
| Policies, RoPA, personas and settings | The server and the database |
| Apps and API keys | The database encryption key and login secrets |
| Consents, requests, breaches and audit records | The keystore that signs evidence certificates |

The database also keeps organisations apart when the application uses its own account. See [Organisation separation](production-deployment-guide.md#organisation-separation).

## 2. Settings

The DPO sets these under Settings, for their own fiduciary.

| Setting | What it does | How to check it |
|---|---|---|
| Personas | The kinds of people your policies cover. A policy can name only these. Each has one active policy. | The list shows which policy uses each. |
| Breach Notification Deadline | Hours to act on a breach: 1 to 72. | A new breach shows the deadline on the Dashboard. |
| Breach Notification Types | A standard message for each kind of breach. | It is offered when you report a breach. |
| Notification Messages | The text a person sees for each event, in each language. | Use the rights portal, then read the notification in your system. |
| Webhooks | Sends events to your systems. | Compliance, Webhook Deliveries. |
| Rights Management App | How people sign in to `/rights`, and the consent QR code. | Sign in to the rights portal. |

### Webhooks

There are two. Each has a URL and a secret.

- Notification Webhook: consent, withdrawal, purge, breach and other notices.
- Purge Webhook: a purge request is created or changes status.

To set one up:

1. Ask your developers for a public `https` address and a secret.
2. Enter both under Webhooks and click Save.
3. Do something that raises an event, such as saving consent in the rights portal.
4. Open Compliance, Webhook Deliveries, and check that it was delivered.

Polling works without any setup here. See the [Webhook](webhook-integration-guide.md) and [Polling](polling-integration-guide.md) guides.

### Sign-in to the rights portal

Dummy OTP (`1234`) is for trying the system. A production install refuses it. There, choose email or SMS, and give the webhook that sends the code.

## 3. Activate Apps

Video: [policy upload and App activation](https://youtu.be/9M1tdKYvz3M?t=139).

Publishing a policy does not let an application use it. Before any integration goes live, the DPO does these steps in the console ([System Integration Guide](system-integration-guide.md#the-dpo-activates-your-app-first)):

1. Personas. Under Settings -> Personas, check the list. Each policy names its persona, and a persona has one live policy. A website notice is a policy of the persona `online_visitor`. A walk-in desk uses `offline_visitor`.
2. App details. The platform administrator sets each App's type (website, walk-in desk, mobile or other). For a website, they also add its web addresses.
3. Activate. Under Apps, the DPO activates each App. Until then, every call with its key is refused.
   - A website App has two separate switches: its hosted widget, and its own banner behind the web team's backend (which turns on its API key). Apps -> Manage opens a screen that offers both, each with its own steps and its own Deactivate. Use either or both, and change over whenever you choose.
   - A walk-in desk is activated by reviewing the `offline_visitor` policy.
   - A mobile or other App is activated by linking a policy and purposes.
   - Apps connected before v0.6.2 stay active, marked *not reviewed*, until the DPO reviews them.
4. Hand over. Give the web team the widget's embed code, or give the integrating team the App's API key.

## 4. Test your policy

Video: [consent and the rights portal](https://youtu.be/9M1tdKYvz3M?t=227).

Do this on a test install, after the policy is published and an App is activated. Open `/rights`, pick your organisation, and sign in with a made-up ID such as `c-test-01` and the OTP `1234`.

| In the rights portal | Check in the DPO console |
|---|---|
| Manage Consent: read the notice in each language, then save your choices. | Audit shows the consent. |
| Consent History: Verify My Consent for a Purpose. | The answer matches your choices. |
| Consent History: withdraw one purpose. | Audit shows the withdrawal. |
| My Rights: Request a copy of my data. | Rights shows the request. It has a deadline only if `ACCESS_SLA_DAYS` is set. |
| Grievances: New Complaint. | Grievances shows it. |
| Consent History: Erasure Request. | Compliance, Run Compliance Check for this person. Purge requests appear within a few minutes. |

The portal cannot test these. Your developers test them with the App or the website:

- children's consent and the guardian check;
- the website widget;
- the consent check your application makes before using data;
- confirming a purge;
- delivery of notifications to your systems.

## 5. Day to day

### Consents given before the Act

People who agreed before the Act must be sent a notice (s.5(2)). As DPO, open Principals and choose Load earlier consents. Pick the policy and a CSV file with `customer_id`, `purpose_id`, `consent_date`, `language` and, for children, `is_child`. Check the file, then load it. Keep the page open. Loading the same file again is safe. Load only consents given before the Act applied: the CMS does not check the date against it. Retention periods run from the day of loading.

### Access requests

For an access request, open it under Rights and choose Draft summary. It is built from the consent records and the RoPA, so keep the processors in your policy and RoPA complete. Check it, add what the CMS does not know, and mark the request Fulfilled. The person reads it in My Rights.

### Who viewed personal data

Viewing a person's records is logged. Filter the Audit screen by Personal Data Viewed. Entries appear within a few minutes.

### Duties

| Task | Who does what |
|---|---|
| Data Retention | Review the RoPA list from time to time. Run the erasure scripts. |
| Rights Requests | Handle access and correction requests in Rights: assign, act, record the outcome. Set `ACCESS_SLA_DAYS` and `CORRECTION_SLA_DAYS` only once counsel confirms the timelines. See [Access and correction requests](../security/rights-requests.md). |
| Purposes and Withdrawal | Close a purpose that is no longer needed (in ROPA: Close purpose, then Revise policy to publish a version without it). Write what happens when each purpose is withdrawn. See [Nominations and purpose lifecycle](../security/nominations-and-purpose-lifecycle.md). |
| Legal Holds | Place and release holds in Compliance when a court order or an investigation needs data kept. Every hold has a reason and an end date. |
| Access and Security | Enrol every ADMIN, DPO and AUDITOR in MFA. Role and tenant checks are always on, so test each role in staging first. See [Access control rollout](../security/access-control-rollout.md) and [Key management](../security/KEY_MANAGEMENT.md). |

## 6. Handle a breach

Video: [rights, erasure and breach](https://youtu.be/9M1tdKYvz3M?t=394).

Before you need it:

- set the deadline, breach types and messages (section 2);
- make sure your systems receive notifications, by webhook or polling.

Important: the CMS holds no contact details. It raises a notification for each affected person. Your systems must send it to them.

When it happens:

1. Open Breach and click Report Breach.
2. Fill in what happened, when it was detected, where, what it may mean for people, what you are doing, and what they can do.
3. Choose who is affected: a purpose, a list of IDs, or a CSV file.
4. Click Preview Message and read it.
5. Click Report Breach & Notify Principals.
6. Tell the Data Protection Board. Record it under Manage, with the Board's reference.
7. Add the cause and the findings as you learn them. Download the two PDF reports.
8. Move the incident to Contained, then Resolved.

### What affected people are told

Preview Message shows what each person will get: the message template, then these points and the contact from the notice (r.7(1)). The text goes out as typed, in every language of the template, so write it in the languages people need. The headings are in English. Your systems deliver it, through the webhook or by polling.

### Breach notification deadline

Every breach reported since v0.5.4 has a deadline: the time it was detected plus 72 hours.

- The DPO can shorten the window in Settings -> Breach Notification Deadline, to between 1 and 72 hours. It cannot go past the legal 72.
- The deadline is fixed when the breach is reported. Changing the setting later only affects new breaches.
- The clock runs while the incident is `OPEN`. It stops the first time the DPO moves it to `CONTAINED` or `RESOLVED`.
- The DPO Dashboard lists open incidents with a countdown, and flags those past their deadline. The Breach page shows each incident's state: counting, overdue, met, or met late.
- It is only shown on the dashboard. No emails or push messages are sent, so the DPO must check the Dashboard.
- Breaches reported before the upgrade show as "not tracked". The CMS does not guess a deadline for them.

### Informing the Data Protection Board

Telling the affected people and telling the Board are two separate duties, with two clocks.

- For every breach reported in v0.6 or later, the Board deadline is also fixed when it is reported: detection time plus the same window, 72 hours by default.
- On the breach page, Board intimation records when the Board was told and the Board's reference. It can be recorded once. The time cannot be in the future or before detection.
- The DPO is alerted once when the deadline is less than 12 hours away, and once if it passes with nothing recorded.
- The DPO Dashboard shows both clocks for each breach. Breaches reported before v0.6 show as "not tracked".
- The PDF report can be downloaded at any time, because the Board's detailed report is due within 72 hours and the breach may still be open. An open breach is marked "interim report".
- Fill in the cause, findings on who caused it and how it will be prevented under Details for the Board Report, as the investigation goes. Anything empty prints as "Not yet recorded" (r.7(2)).

Details: [Erasure, retention and breach](../security/erasure-retention-breach.md).

### Long lists of affected people

The Breach page accepts a CSV upload of affected people's IDs. It is queued as a `BREACH_NOTIFY` background job, for lists too long for the text box.

## 7. Reports and exports

Besides the JSON client API (see the [System Integration Guide](system-integration-guide.md)), the console offers bulk exports for compliance records and reports. All are CSV (`text/csv`), so they open in any spreadsheet. You are not tied to any vendor.

### RoPA register export

`POST /api/v1/console/ropa` with `_func: export_ropa` and a `fiduciary_id` downloads the organisation's full Record of Processing Activities as a CSV file (`ropa_export.csv`). Each entry has:

- activity name, purpose, legal basis, s.7 clause and basis justification;
- data categories and data subject categories;
- retention period and start event;
- processors, transfers abroad and security measures;
- status, version, and the counts of live and withdrawn consents.

The download is immediate; there is no job queue. An optional `legal_basis` limits it to one basis. `"legal_basis": "not_consent"` exports the legitimate-use register: every activity not based on consent.

### Background export jobs (Reports)

Larger exports run in the background through the `Job` service (`_func: create_job`, `list_jobs`, `download_file`), so they don't hold up the request:

1. `create_job` queues a job with `job_type: EXPORT`, a `subtype` naming the data, and an optional date range. The subtypes are `CONSENT`, `PRINCIPAL`, `COMPLIANCE`, `GRIEVANCE`, `AUDIT`, `PARENT_CONSENT`, `ADMIN_LOGS`, `ROPA_REPORT`, `MINOR_GUARDIAN_AUDIT` and `NOTIFICATION_LOG`. `NOTIFICATION_LOG` covers one day per export: `start_date` and `end_date` must be the same date.
2. A background worker (`JobManager`) picks up the `PENDING` job, runs the query, and writes a CSV file to disk (`TSI_EXPORT_PATH`, by default `/var/lib/tsi/exports/`).
3. `list_jobs` shows the job's status (`PENDING` -> `COMPLETED`), so the console can show progress.
4. `download_file` returns the finished file as `text/csv`. Only the caller's own organisation (or an `ADMIN`) can fetch it. A job ID from another organisation gets `403 Forbidden`. The file path is checked against the export folder, so it cannot point elsewhere.

### Auditing minor consent (guardian reference)

This section covers the DPO's view. For the full picture (what the application must do, what the CMS stores, and the limits), see the [Parental Consent Guide](parental-consent-guide.md).

The CMS does not decide who is a minor. It also does not stop consent being recorded without a guardian reference, because the guardian's check can take days. That is the collecting application's job. When it knows the person is a minor, it must:

1. record the guardian check with `record_parent_consent`. This is what marks the person as a minor;
2. send the `verification_log_id` it returns with `record_consent`. If the check arrives later, record the consent again with it.

The application can send `is_minor: true` with the consent. The CMS then refuses it for processing (`validate_consent` returns `GUARDIAN_VERIFICATION_PENDING`) until the guardian is verified. Until the reference is recorded, the consent shows as "Missing reference" below. Follow it up with the application's owner.

What the CMS gives you is a way to check afterwards. DPO Console -> Principals -> Guardian Consent Audit shows, for every principal flagged `MINOR` or with a lawful guardian, whether each consent record has a guardian reference that belongs to that child:

| Finding | Meaning |
|---|---|
| OK | A reference is there. The verification log is for this child and this organisation, and its guardian matches the principal's `guardian_id`. |
| Missing reference | A consent has no `verification_log_id`. A record that only withdraws, or carries earlier choices forward, needs none and is not listed. |
| Reference mismatch | The reference points to a log for another child, another organisation or another guardian. |

The panel lists the 100 most recent findings. It can be limited to active consents. For an auditor, Reports -> Guardian Consent Audit exports every consent record of these principals as CSV, findings first, for the consent dates you choose. Pick a wide range to get everything.

What it cannot tell you:

- It only covers principals an application has flagged as `MINOR`, or as having a lawful guardian. The default is `ADULT`.
- It checks no one's age or identity.
- Consents given before an application flagged the person show as "Missing reference". Review those with the integration's owner. Don't treat them as automatic breaches.
