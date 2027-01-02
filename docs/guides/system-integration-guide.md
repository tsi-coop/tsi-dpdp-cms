# System Integration Guide

Document version: 1.2
Audience: developers at Data Fiduciaries and Data Processors who connect their own backends to the client API.

---

## Quickstart

Record a choice, check it, and erase data when asked, with `curl`. The same calls run as one script in [`examples/backend/quickstart`](../../examples/backend/quickstart/).

Before you start:

- an App, with an API key that has the `READ`, `WRITE` and `PURGE` scopes;
- a published policy. These calls use the purposes `customer_account` and `customer_analytics` from the [sample customer policy](../../examples/policy/website/website_customer_v1.json);
- the DPO has [activated the App](#the-dpo-activates-your-app-first). Until then every call gets `403`.

Set these once:

```bash
export CMS=http://localhost:8080
export KEY=<api key>  SECRET=<api secret>
export FIDUCIARY_ID=<fiduciary id>  POLICY_ID=<policy id>
cms() { curl -s -X POST "$CMS/api/v1/client/$1" -H 'Content-Type: application/json' -H "X-API-Key: $KEY" -H "X-API-Secret: $SECRET" -d "$2"; echo; }
```

Step 1: get the notice, and show it to your user.

```bash
cms policy '{"_func":"get_active_policy","fiduciary_id":"'$FIDUCIARY_ID'","policy_id":"'$POLICY_ID'","jurisdiction":"IN"}'
```

Step 2: record what they chose. Use the `policy_version` you showed.

```bash
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cms consent '{"_func":"record_consent","user_id":"c-1001","policy_id":"'$POLICY_ID'","policy_version":"1.0",
  "data_point_consents":[
    {"data_point_id":"customer_account","consent_granted":true,"purpose_agreed_to":"Your Account","timestamp_updated":"'$NOW'"},
    {"data_point_id":"customer_analytics","consent_granted":true,"purpose_agreed_to":"Account Analytics","timestamp_updated":"'$NOW'"}]}'
```

Step 3: check before each use of the data. Go ahead only if `consent_granted` is `true`.

```bash
cms consent '{"_func":"validate_consent","user_id":"c-1001","required_purpose_id":"customer_analytics"}'
```

Step 4: send a withdrawal when they change their mind. The check in step 3 now says `false`.

```bash
cms consent '{"_func":"withdraw_consent","user_id":"c-1001","policy_id":"'$POLICY_ID'","purpose_ids":["customer_analytics"]}'
```

Step 5: send an erasure request when they ask to be erased.

```bash
cms consent '{"_func":"erasure_request","user_id":"c-1001","policy_id":"'$POLICY_ID'"}'
```

Step 6: fetch your purge requests. The CMS raises them on its next nightly run. To see them sooner on a test install, the DPO opens Compliance and clicks Run Compliance Check.

```bash
cms compliance '{"_func":"list_purge_requests","status":"PURGE_INITIATED"}'
```

Step 7: erase the data in your system, then confirm each request with its `id`.

```bash
cms compliance '{"_func":"update_purge_status","id":"<id from step 6>","status":"PURGE_COMPLETED","details":"Analytics events deleted."}'
```

To be told of events as they happen, add [webhooks](webhook-integration-guide.md) or [polling](polling-integration-guide.md). How the CMS decides what to purge is in the [Compliance Engine Guide](compliance-engine-guide.md).

## 1. Overview

This guide covers the client API. Your backend calls it to:

- deliver the notice;
- record consent;
- check consent before processing;
- run a person's rights dashboard;
- follow purges through to the end.

There is also an [OpenAPI 3.0 spec](../api/openapi.yaml) for the same API. Use it to generate clients, check requests and answers, or as a structured reference next to this guide. It was checked against the service code. It also notes where the server differs from this guide's examples, such as fields it ignores and two error messages that name the wrong field. Where the two disagree, the spec describes what the server really does.

This guide does not cover:

- Receiving events afterwards. See the [Webhook Integration Guide](webhook-integration-guide.md) (push) and the [Client Polling Integration Guide](polling-integration-guide.md) (pull) for `list_notifications`, `list_purge_requests` and their events.
- Writing policies and the DPO Console workflow. See the [Implementation Guide](implementation-guide.md).

## 2. Authentication

Every call below is a `POST` with a JSON body and these headers:

```
Content-Type: application/json
X-API-Key: <App's API key, a UUID>
X-API-Secret: <that App's API secret>
```

The key points to exactly one App and its fiduciary. So for most calls you never pass a `fiduciary_id`. The exception is `get_active_policy`, which needs it. The CMS stores only a hash of the secret and never shows it again after the key is created. Store it safely when you create it.

Two more things about this login model:

- It is not the only way in. The person's own rights portal signs in with a Bearer JWT, issued after an OTP login, not with an API key. That route can call the same `_func` values, with one exception: PURGE functions are blocked. Only App API keys can call `list_purge_requests` and `update_purge_status`.
- Only an ADMIN console user can create or manage API keys. Each key gets its own set of scopes when it is created (see section 3). A key with only `READ` cannot call `record_consent`.

The DPO and Operator Console uses a separate Bearer JWT scheme. It is not covered here.

## 3. Permission Scopes

Every `_func` below needs one of three scopes. The CMS checks it on every call, against the App's key:

| Scope | Functions |
|---|---|
| `WRITE` | `record_consent`, `record_parent_consent`, `link_user`, `withdraw_consent`, `submit_grievance`, `mark_notification_read`, `erasure_request`, `submit_grievance_feedback`, `upload_grievance_attachment`, `submit_rights_request`, `create_nomination`, `revoke_nomination` |
| `READ` | `get_active_consent`, `list_consent_history`, `get_consent_record_details`, `validate_consent`, `get_grievance`, `list_user_grievances`, `get_policy`, `get_active_policy`, `list_notifications`, `list_active_policies`, `get_grievance_attachment`, `get_rights_request`, `list_user_rights_requests`, `list_nominations`, `get_withdrawal_implications`, `list_closed_purposes` |
| `PURGE` | `list_purge_requests`, `update_purge_status` |

Ask only for the scopes your integration needs. A processor that only checks consent, for example, needs just `READ`.

### Website consent widget

For a website, the CMS can host the consent banner and the preference centre. The site adds one script tag, with no API key. See the [Website Guide](website-consent-banner-integration-guide.md#route-1-the-hosted-widget).

#### Google Tag Manager and Google Consent Mode

The widget can tell Google tags what each visitor chose. See [Google Tag Manager and Google Consent Mode](website-consent-banner-integration-guide.md#google-tag-manager-and-google-consent-mode).

### The DPO activates your App first

Until the DPO activates the App (DPO console -> Apps), every call with its key gets `403` "The DPO has not activated this App yet." Activate first, then connect:

| App type | What the DPO does |
| --- | --- |
| Website | Chooses the route: the hosted widget (sets it up and activates it; no API key needed), or the own banner behind your backend (activates the App, which turns its API key on), or both. Each is switched on and off separately. |
| Walk-in desk | Reviews the `offline_visitor` policy and activates. |
| Mobile, other | Chooses the policy and purposes, then activates. |

If the DPO deactivates the App, `record_consent`, `record_parent_consent` and `link_user` are refused. Withdrawals, erasure requests, purge requests, purge confirmations and reads keep working.

A website may use the widget, its own banner, or both. The organisation can move between them at any time. Turning the widget on or off never changes whether the API key works, and the other way round.

Changing an App's type removes its activation. For a website or walk-in desk, it also drops the purpose link. Apps already connected at the upgrade stay active, and the DPO sees them as not reviewed.

## 4. Routing

Each resource has one endpoint. The `_func` field in the JSON body picks the operation, not the URL path:

| Resource | Endpoint |
|---|---|
| Policy | `POST /api/v1/client/policy` |
| Consent | `POST /api/v1/client/consent` |
| Grievance | `POST /api/v1/client/grievance` |
| Notification | `POST /api/v1/client/notification` |
| Compliance (purge) | `POST /api/v1/client/compliance` |
| Access, correction and nomination requests | `POST /api/v1/client/rights` |
| Closed purposes | `POST /api/v1/client/purpose` |

Always call the base path above. Anything added after it, such as `/api/v1/client/consent/validate`, is ignored. Only `_func` decides what runs.

## 5. Consent Collection

### Choosing the principal ID

`user_id` is whatever your application sends. Do not use email addresses or phone numbers as the principal ID. Send an opaque ID from your own system, such as a customer number or a UUID. Keep the link to the person in your own database.

Put the kind of principal in front of the ID. The CMS knows a principal by the ID plus the fiduciary. So two systems that both have a "1234" would quietly share one consent record. A short, fixed prefix per kind keeps them apart:

| Kind of principal | Example |
|---|---|
| Customer | `c-1234` |
| Employee | `e-2345` |
| Patient | `p-3455` |

- One person, two kinds, two principals. Someone who is both a customer and an employee is two principals (`c-1234` and `e-2345`), each with their own consent history. This is on purpose. What a person agreed to as a customer says nothing about their job.
- Keep the prefix neutral. The ID appears as plain text in the database, the audit trail and webhook payloads. It must not reveal anything sensitive. A prefix such as `p-` for "patient" tells anyone reading a log line that the person is a patient. Where the kind itself is sensitive, use a code only you can read, for example `x7-3455`.
- Decide the format once. Matching is exact, so use the same case and separator every time. Never change it later: that would break the consent history.
- Nothing that identifies anyone. No names, email addresses, phone numbers or national ID numbers, in the prefix or in the rest.
- The ID is stored in consent records, the audit trail, webhook payloads and exports. An opaque ID does not identify anyone by itself, so a leaked copy of the CMS data reveals much less. It is still personal data, because you can link it to a person. That is why the database disk and its backups must be encrypted (see the [Production Deployment Guide](production-deployment-guide.md)).
- Wherever this guide shows `user_id`, `child_principal_id`, `guardian_principal_id` or `authenticated_user_id`, the value is this opaque ID.
- Use a different ID for each persona of the same person, for example one as a customer and another as an employee. The CMS holds one current consent record per ID.
- The CMS does not check the format, so existing integrations keep working. This is advice for new ones.

### Dates on each purpose

Each entry in a stored record's `data_point_consents` has two dates. The server sets them and ignores any you send.

- `changed_at`: when the answer for that purpose last changed.
- `collected_at`: when the current "yes" was first given. Saving the same "yes" again, changing another purpose, or withdrawing does not move it. A "yes" after a withdrawal starts a new one. A purpose never granted has no `collected_at` and no `consent_expiry`.

For retention counted from collection, `consent_expiry` is `collected_at` plus the period. So sending an unchanged "yes" again does not extend it. The retention job uses the period of the active RoPA entry for that purpose in that policy. If there is none, it uses the policy's own. Once a purpose has lapsed, a stored `consent_expiry` later than its due date is brought back to that date, and `validate_consent` refuses it.

### Personas

A policy names the people it covers in `data_subject_categories`. Each fiduciary keeps a list of valid values. The DPO looks after it under Settings. It starts with `online_visitor`, `offline_visitor`, `customer` and `employee`. The two visitor personas are built in and cannot be removed.

- Saving a draft with another value returns `warnings`. Submitting it is refused.
- A policy must name at least one persona.
- A persona may belong to only one active policy.
- A visitor persona needs a policy of its own.

### Withdrawal route, Board statement and DPO contact in the notice

Every language block of a policy carries `withdrawal_info`, `links.withdraw_consent_url`, `board_complaint_info` and `grievance_redressal_info` (DPDP s.5(1), s.8(9) and Rules r.3(c), r.9). The CMS will not send a version for review without them. `get_policy` and `get_active_policy` return them with the rest of the notice.

Wherever your App asks for consent, show the withdrawal text with its link, and the Board statement. The page at `withdraw_consent_url` must make withdrawing as easy as consenting: one screen, no extra sign-ups. Call `withdraw_consent` from it. The hosted widget and the rights dashboard already show these texts.

`grievance_redressal_info` is the DPO's contact. Publish it where people can find it in your App, such as the privacy or help screen. Every reply to a person who uses their rights must also give it. So `submit_grievance`, `get_grievance`, `submit_rights_request` and `get_rights_request` return it as `dpo_contact`. Show it with the reply. Pass `language`, such as `hi`, to get it in the person's language. It comes from the policy behind the person's consent, or from the latest live policy if they have none. It is `null` if the policy gives none.

### Legal basis of a purpose

Each purpose in a policy says what it rests on: `"legal_basis_type": "consent"`, `"legitimate_use"` or `"legal_obligation"`. A new policy version must set it on every purpose. In versions approved before this rule, a missing value means consent.

A purpose not based on consent also names its DPDP Act s.7 clause in `legitimate_use_clause` (`7(a)` to `7(i)`), and says why in `legitimate_use_justification`. The free-text `legal_basis` is only for people to read.

For a purpose not based on consent:

* show it for information, with no switch;
* do not send a choice for it. A linked App and the wallet are refused if they do;
* do not gate the processing on `validate_consent`. It returns `consent_granted: false` with `reason: NOT_CONSENT_BASED`;
* after an erasure request, expect a purge request for a `7(a)` purpose (data the principal gave of their own accord), but not for the other clauses. See [section 8](#8-erasure-requests-and-the-purge-lifecycle).

### Knowing when to ask again

![Re-consent process](../images/reconsent-process.png)

The diagram shows the whole flow. The DPO activates a version. The CMS sends one webhook. Your application asks again, using `get_active_consent`, and `validate_consent` before processing. Source: [`reconsent-process.svg`](../images/reconsent-process.svg).

With an App key, `get_active_consent` adds `reconsent` to the record:

```json
"reconsent": {
  "active_policy_version": "2.0",
  "needs_answer": [ { "purpose_id": "purpose_analytics", "why": "CHANGED" } ]
}
```

Ask only about the purposes listed, and only when the list is not empty. `why` is one of:

- `NOT_ANSWERED`: no choice yet;
- `CHANGED`: the purpose differs, in some language, from the version the person answered;
- `ASK_EVERYONE_AGAIN`: the DPO asked for it. `ask_again_reason` says why.

Recording a choice for a purpose answers it. Until then, do not start processing for a purpose that is new or changed. A purpose listed as `ASK_EVERYONE_AGAIN` is unchanged and may continue. `validate_consent` does not enforce this for you.

* A `404` means there is no record. Every consent purpose needs an answer.
* Pass `policy_id` if your users can hold consent under more than one policy. `reconsent` is left out when the record returned is not under one of a linked App's policies.

`validate_consent` carries the same signal for the purpose you ask about, when the principal has a consent record:

```json
{ "success": true, "consent_granted": true, "reconsent_needed": true, "reconsent_why": "CHANGED", "active_policy_version": "2.0" }
```

It is only a signal. `consent_granted` still reports the answer the principal gave, so processing is not blocked. Showing the consent form again is your application's job. `reconsent_why` and `ask_again_reason` appear only when `reconsent_needed` is `true`.

One webhook per new version. When a policy version that asks anyone to answer again goes live, the CMS sends your `NOTIFICATION` webhook one `policy_reconsent_required` event (see the [Webhook Integration Guide](webhook-integration-guide.md)). It names the policy, the version and the purposes, never a principal. The CMS holds no contact details, so you decide how to reach your people.

### Apps linked to purposes

The DPO can link your App to one or more policies and some of their purposes (DPO console -> Apps). For example, a lending app and an insurance app can each take their own part of the customer policy. An App for customers and staff can take purposes from a customer policy and an employee policy. Website Apps and visitor policies are not linked. Until the DPO links an App, nothing changes.

Once it is linked, calls with that App's key behave as below. You send nothing extra: the CMS knows the App from the key.

| Call | Linked App |
|---|---|
| `get_policy`, `get_active_policy` | A linked policy, with `data_processing_purposes` in every language cut down to your purposes. For `get_active_policy`, an App with several links sends `policy_id` to say which. A policy that is not linked gets `403`. |
| `list_active_policies` | Only the linked policies. |
| `record_consent` | A purpose you are not linked to, or another policy, gets `403`, and nothing is recorded. Purposes you do not name keep their earlier choice. |
| `link_user` | `409` if the visitor's consent is under a policy your App is not linked to. |
| `get_active_consent` | Says which of the App's purposes need an answer (above). |
| `withdraw_consent`, `erasure_request`, `validate_consent` and other reads | The same as for any App. |

- One screen can ask for fewer purposes with `"purpose_ids": ["purpose_a", "purpose_b"]`. Every one must be linked.
- A new policy version does not add purposes to your App until the DPO chooses them.
- Purge requests go to every App linked to the purpose, and to Apps that have called `validate_consent` for it.
- Visitor policies (`online_visitor`, `offline_visitor`) are never linked. The App that collects a visitor's consent counts as linked to it, and gets its purge requests.
- The administrator makes a reception or kiosk system an App of type walk-in desk (`walkin_desk`). Like a website, it takes no purpose link. Record walk-in consent with that App's own key, so it can be told what to purge.

One ID per persona is enforced. For every App, linked or not, a call that records consent gets `409` when the ID holds a current "yes" under another active policy. Use a different ID for each persona. If the other policy has been archived, the save is accepted.

### Get Active Policy

```json
{ "_func": "get_active_policy", "fiduciary_id": "<uuid>", "jurisdiction": "IN" }
```

Both fields are required. This is the one call where you pass `fiduciary_id`: it says whose policy to fetch. It returns the published policy (purposes in each language, data categories and so on) for showing the notice.

### Get a Specific Policy Version

```json
{ "_func": "get_policy", "policy_id": "p4" }
```

Use it to show a specific version, for example a past one for an audit.

- `version` is optional. Without it, you get the policy's live (`ACTIVE`) version, even while a draft or a version under review exists.
- If nothing is live, you get the policy's only non-archived version. If it has none, or several, you get a `400` asking you to name one.
- A policy has only one live version at a time.
- Versions are required and are dotted numbers, such as `1.0` or `2.1.3`.

### Record Consent

```json
{
  "_func": "record_consent",
  "user_id": "data_principal_xyz123",
  "policy_id": "p13",
  "policy_version": "1.0",
  "timestamp": "2025-11-30T10:00:00Z",
  "jurisdiction": "IN",
  "language_selected": "en",
  "consent_status_general": "custom",
  "consent_mechanism": "preference_center_save_click",
  "ip_address": "192.168.1.10",
  "user_agent": "Mozilla/5.0 ...",
  "data_point_consents": [
    {
      "data_point_id": "purpose_account_management",
      "consent_granted": true,
      "purpose_agreed_to": "Account Registration & Management",
      "timestamp_updated": "2025-10-07T05:22:25.529Z"
    }
  ]
}
```

Required: `user_id`, `policy_id` and `data_point_consents`. Each entry needs `data_point_id`, `consent_granted`, `purpose_agreed_to` and `timestamp_updated`. Everything else is optional.

Policy version. Every consent record is stamped with the policy's `ACTIVE` version, and that version goes into the evidence certificate. Send `policy_version` as the version your screen showed the person. It is the `version` that `get_active_policy` returned.

- If it is missing or blank, the active version is used.
- If it is not the active version, the call gets `409 Conflict`, and the message names both versions. This happens, for example, when the DPO publishes a new version while the person is reading. Fetch the active policy again, show it, and ask again.
- A policy with no active version returns `400`.

One purpose, or some purposes. You need not send every purpose. Name only the ones you are asking about, for example a purpose added in a new version:

```json
{
  "_func": "record_consent",
  "user_id": "data_principal_xyz123",
  "policy_id": "p13",
  "data_point_consents": [
    { "data_point_id": "purpose_new_offers", "consent_granted": true, "purpose_agreed_to": "Personalised offers", "timestamp_updated": "2026-11-15T10:00:00Z" }
  ]
}
```

The call changes the purposes it names. It keeps the person's other choices from their active record for this policy. Each kept choice is marked with `carried_from_record_id` and `given_under_policy_version`, so the new record shows what was agreed and under which version. A kept choice keeps its original expiry. `purposes_carried_over` in the answer says how many were kept.

* A purpose you never sent is not consent. `validate_consent` returns not granted.
* Leaving a purpose out does not withdraw it either. To withdraw, send `consent_granted: false` for it, or use `withdraw_consent` with `purpose_ids`.
* Choices for purposes the policy no longer has are dropped. Nothing is carried over from a record under a different policy.
* An unknown purpose, a repeated one, a missing `consent_granted`, or an empty list gets `400`. A closed purpose cannot be granted (`403`).
* A person with no earlier consent gets a record with just the purposes you sent.

Watch out: whatever you send in `consent_status_general` is ignored. The server always records `CONSENT_GIVEN` for this call. Don't use that field for a partial or declined state. Each purpose's yes or no lives in `data_point_consents`.

### Minors (children)

If the principal is a child, your application must collect verifiable parental consent and tell the CMS.

1. Call `record_parent_consent`. This is what marks the principal as a minor. `link_user` ignores age fields.
2. Send the `verification_log_id` it returns with every `record_consent` for that child.

The guardian's check can take days, so the CMS accepts the child's consent before it arrives. Send `is_minor: true` with `record_consent`.

- The CMS records the principal as a minor, with verification pending.
- Until `record_parent_consent` verifies the guardian, `validate_consent` returns `consent_granted: false` with `reason: GUARDIAN_VERIFICATION_PENDING`. After that, the same consent passes. You need not record it again.
- Always call `validate_consent` before processing. Do not process on a refusal.
- The consent shows in the Guardian Consent Audit as "Missing reference" until you record it again with the `verification_log_id`. Name any one purpose; the others stay.

The CMS records the reference and lets the DPO audit it. It does not check ages or guardians. It cannot know about a child your application never declares. The full flow, the audit view and the limits are in the [Parental Consent Guide](parental-consent-guide.md).

Tracking and targeted advertising. A policy may mark a purpose `"child_restricted": true`. This means it involves tracking, behavioural monitoring or targeted ads. These may not be done to a child, even with a guardian's consent (DPDP s.9(3)).

- A child is a principal stored as a minor, sent with `is_minor: true`, or sent with a `verification_log_id`.
- For a child, `record_consent` refuses a "yes" for such a purpose with `403`, and records nothing. Send it as not granted, and don't show the child a switch for it.
- For a child, `validate_consent` answers `consent_granted: false` with `reason: RESTRICTED_FOR_CHILD`. This holds even for a "yes" recorded before the CMS knew the principal was a child.
- Treat it like any other "no". Do not track, monitor or target ads at that person for that purpose.
- Adults are not affected.

### Link Identity

```json
{
  "_func": "link_user",
  "anonymous_user_id": "data_principal_xyz123",
  "authenticated_user_id": "c-98a7b6c5"
}
```

When the user logs in, this moves the consent history of the anonymous session to the account ID.

Both IDs must hold their consent under the same policy. If the anonymous ID's consent is under a different policy from the account's, the call gets `409 Conflict` and nothing changes.

## 6. Processing & Validation

### Validate Consent

```json
{ "_func": "validate_consent", "user_id": "c-98a7b6c5", "required_purpose_id": "purpose_marketing_offers" }
```

Send `required_purpose_id` exactly as the policy spells it, capitals included. `Purpose_Marketing_Offers` is a different ID, and the answer is `consent_granted: false`.

A quick yes-or-no check: is this purpose granted now? Call it from your processor before you act on the data, not just once when consent is collected. Every successful check is recorded (the `consent_validations` table). That record later decides which Apps are told when this person's data must be purged (see section 8).

## 7. User Rights & Dashboard

### Get Active Consent State

```json
{ "_func": "get_active_consent", "user_id": "c-98a7b6c5" }
```

The person's full current consent state. Use it for a rights or preferences dashboard.

### Withdraw Consent

```json
{ "_func": "withdraw_consent", "user_id": "c-98a7b6c5", "reason": "" }
```

`reason` is optional, and the server does not keep it for an App. You do not pass `fiduciary_id`; it comes from your API key. A DPO who withdraws or erases from the console must give a written reason and the person's grievance or rights request reference.

### Erasure Request

```json
{ "_func": "erasure_request", "user_id": "c-98a7b6c5", "reason": "" }
```

The same shape as `withdraw_consent`. Only `_func` differs. The server handles it differently: it does not purge at once (see section 8).

### Access and correction requests, nominations, and closed purposes

Your App's key can call:

- `submit_rights_request` (`type` `ACCESS` or `CORRECTION`, and `description`), `get_rights_request`, `list_user_rights_requests`;
- `create_nomination`, `list_nominations`, `revoke_nomination`;
- `get_withdrawal_implications` (`policy_id`, optional `purpose_ids`);
- `list_closed_purposes`.

The first six go to `/api/v1/client/rights`. `get_withdrawal_implications` goes to `/api/v1/client/consent`. The fiduciary always comes from your key.

What each does, and what the CMS does not do on purpose, is in [Access and correction requests](../security/rights-requests.md) and [Nominations and purpose lifecycle](../security/nominations-and-purpose-lifecycle.md). For example, the CMS holds no personal data values for an access request, and a nomination gives the nominee no access.

A granted purpose that the DPO has closed is refused by `record_consent` with `403`. You may send consent for some purposes, or just one. The call changes the purposes it names and keeps the person's other choices (see [Consent capture](../security/consent-capture.md)). A minor's consent is accepted before the guardian's check arrives; send `record_parent_consent` when it does.

`erasure_request` needs an existing consent record for the person. Without one, it returns `404`.

### Grievances

```json
// Submit
{
  "_func": "submit_grievance",
  "user_id": "c-98a7b6c5",
  "type": "ERASURE_REQUEST",
  "subject": "Request to delete my account data",
  "description": "I would like all my personal data associated with my account to be permanently deleted from your systems as per my right to erasure.",
  "attachments": [],
  "language": "en"
}

// List a user's grievances
{ "_func": "list_user_grievances", "user_id": "c-98a7b6c5" }

// Get one
{ "_func": "get_grievance", "grievance_id": "fac73135-ab28-43e0-9cf4-5d20053e61f6" }
```

`type`, `subject` and `description` are required. `attachments` and `language` are optional.

## 8. Erasure Requests and the Purge Lifecycle

`erasure_request` does not create a purge request straight away. It:

1. Closes the person's current consent record and adds a new one that marks the erasure request.
2. Queues the person for the nightly Consent Expiry Service (CES) job.

The `purge_requests` rows are created later, when that nightly job runs, up to about 24 hours later. So are the `purge_request_created` webhook and the entries you see when you poll `list_purge_requests`. Each has `status: PURGE_INITIATED`, `trigger_event: ErasureRequest` and the `purpose_id` it is for.

Which purposes get a purge request:

| Purpose | Purge request on erasure? |
|---|---|
| Rests on consent, granted now or withdrawn earlier | Yes |
| Rests on `legitimate_use_clause` `7(a)`: data the principal gave of their own accord | Yes. The right to erasure covers it (DPDP s.12(1)), though the principal never made a choice for it. |
| Any other s.7 clause (7(b) to 7(i)) or `legal_obligation` | No. The ground that allows the processing does not end with the request. |

For each of those purposes, CES finds the Apps that checked, collected or are linked to it. It creates one purge request per App. A purpose with no App still gets a purge request, with no App attached, so the DPO can see it. No App is told about that one.

An example. A retail App is linked to three purposes:

- `purpose_account_loyalty` (consent);
- `purpose_personalized_offers` (consent, withdrawn last month);
- `purpose_order_fulfillment` (7(a): the address and payment details given to place an order).

After the customer's erasure request, the App receives three purge requests, one per purpose. The account and offers data can usually go. For the order data, the App erases what it no longer needs. It keeps what it must, such as an order not yet delivered, or the tax records of the sale.

Keeping data you must keep. A purge request asks; it does not make you break another law. Under s.8(7), data may be kept while it is still needed for its purpose, or where a law requires it. Do not delete that data, and do not ignore the request. Report it with `update_purge_status`, status `LEGAL_HOLD_APPLIED`, and `details` saying what is kept and why (see [section 9](#9-confirming-purge-status)). Purge everything else and confirm as usual.

Design for this. Don't expect `erasure_request` to trigger a purge in your systems at once. From here the flow is the same as in the [Webhook Integration Guide](webhook-integration-guide.md) and the [Client Polling Integration Guide](polling-integration-guide.md): `PURGE_INITIATED` → your App fetches or receives the request → you purge in your own system → `update_purge_status`.

## 9. Confirming Purge Status

```json
{
  "_func": "update_purge_status",
  "id": "4ab8acb4-1cd6-4234-a981-01ceb23101a5",
  "status": "PURGE_COMPLETED",
  "details": ""
}
```

`id`, `status` and `details` are all required. The useful `status` values, the same ones the DPO Console offers, are `PURGE_IN_PROGRESS`, `PURGE_COMPLETED`, `PURGE_FAILED`, `PURGE_CANCELLED` and `LEGAL_HOLD_APPLIED`.

`LEGAL_HOLD_APPLIED` from your App is a report. It says you must keep the data because of a legal duty of your own, for example tax records. Put which duty in `details`, in at least 10 characters. For example, for a 7(a) order purpose after an erasure:

```json
{
  "_func": "update_purge_status",
  "id": "9c1e57d2-0b6a-4f0e-8d55-3a2f1c7e6b90",
  "status": "LEGAL_HOLD_APPLIED",
  "details": "Invoices for order 4412 kept 8 years under the CGST Act; delivery address erased."
}
```

The DPO is told and sees your reason. The purge request is not put on hold, and its status does not change. So keep reporting as usual: confirm `PURGE_COMPLETED` once you have erased what you may. Only the DPO can place a legal hold.

`PURGE_CANCELLED` means the erasure request was withdrawn before the purge ran, for example because the person changed their mind. The DPO normally sets it from the console, not an integration.

- If your App sees `PURGE_CANCELLED` for a request it has not yet purged, by a `purge_request_status_updated` event or when polling, it must not purge.
- A cancelled request no longer matches the `PURGE_INITIATED` filter. Apps that poll `list_purge_requests` for `PURGE_INITIATED` simply stop seeing it.
- Do not set `PURGE_CANCELLED` on a request that is already `PURGE_COMPLETED`. The data is gone, and the record should say so.

Rules (since v0.6):

- The purge must belong to your App. Otherwise you get `403`.
- `status` must be a known value.
- `PURGE_COMPLETED` and `PURGE_CANCELLED` are final. Any later change gets `409`.
- Through an API key you can report `PURGE_IN_PROGRESS`, `PURGE_COMPLETED` and `PURGE_FAILED`, and report a legal duty with `LEGAL_HOLD_APPLIED` (above). Cancelling is the DPO's decision.
- Who confirmed, and when, come from your key, never from the request.
- You may add `records_affected`, a whole number. The DPO sees it as your claim, because the CMS cannot count records in your systems.

Each purge request has an `action`. Every new purge has `ERASE`. An older purge may carry `DE_IDENTIFY`: for those, de-identify the data instead of deleting it, then confirm as usual. A purge for a person under a legal hold is not released to you until the hold ends.

## 10. Notification & Purge Polling/Webhooks

After you call `validate_consent` or `erasure_request`, notifications and purge requests reach you separately. See the [Webhook Integration Guide](webhook-integration-guide.md) for push delivery, and the [Client Polling Integration Guide](polling-integration-guide.md) for polling, the reliable route (`list_notifications`, `mark_notification_read`, `list_purge_requests`).
