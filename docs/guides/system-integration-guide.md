# System Integration Guide

**Document Version:** 1.0
**Audience:** Developers at Data Fiduciaries and Data Processors integrating the client-facing API into their own backend stacks.

---

## 1. Overview

This guide covers the client API: the endpoints your backend calls to run notice delivery, capture consent, validate processing authorization in real time, drive a Data Principal's rights dashboard, and track purge fulfillment.

A machine-readable [OpenAPI 3.0 spec](../api/openapi.yaml) for this same API is also available - use it for client generation, request/response validation, or a structured reference alongside this guide's narrative walkthrough. It was verified directly against the service source, and calls out several real discrepancies from this guide's own examples (silently-ignored fields, two error messages that name the wrong field, and more) - where the two disagree, the spec's notes reflect actual server behavior.

It doesn't cover:

- **Consuming events after the fact** - see the [Webhook Integration Guide](webhook-integration-guide.md) (push) and the [Client Polling Integration Guide](polling-integration-guide.md) (pull) for `list_notifications`/`list_purge_requests` and their event equivalents.
- **Policy authoring and the DPO Console workflow** - see the [Implementation Guide](implementation-guide.md).

## 2. Authentication

Every call below is `POST`, JSON body, with:

```
Content-Type: application/json
X-API-Key: <App's API key, a UUID>
X-API-Secret: <that App's API secret>
```

The key resolves server-side to exactly one App and its fiduciary - you never pass a `fiduciary_id` yourself for most calls (see per-function notes below; the exception is `get_active_policy`, which requires it explicitly). The secret is checked against a hashed value stored server-side; it is never transmitted back to you after the key is created, so store it securely at generation time.

Two things worth knowing about this auth model:

- **It's not the only auth path.** The Data Principal's own self-service rights portal authenticates with a Bearer JWT instead (issued after OTP/login), not an API key/secret. That path can call the same `_func` values, with one exception: **PURGE-scoped functions are blocked over a Principal JWT** - only App API keys can call `list_purge_requests`/`update_purge_status`.
- **Only an ADMIN console user can create or manage API keys**, and each key is granted a specific, per-key set of permission scopes at creation time (see section 3). A key with only `READ` cannot call `record_consent`.

The DPO/Operator Console uses a completely separate Bearer-JWT scheme, unrelated to this API - not covered here.

## 3. Permission Scopes

Every `_func` below requires one of three scopes, enforced on every call against the calling App's key:

| Scope | Functions |
|---|---|
| `WRITE` | `record_consent`, `record_parent_consent`, `link_user`, `issue_widget_token`, `transfer_visitor_consent`, `withdraw_consent`, `submit_grievance`, `mark_notification_read`, `erasure_request`, `submit_grievance_feedback`, `upload_grievance_attachment`, `submit_rights_request`, `create_nomination`, `revoke_nomination` |
| `READ` | `get_active_consent`, `list_consent_history`, `get_consent_record_details`, `validate_consent`, `get_grievance`, `list_user_grievances`, `get_policy`, `get_active_policy`, `list_notifications`, `list_active_policies`, `get_grievance_attachment`, `get_rights_request`, `list_user_rights_requests`, `list_nominations`, `get_withdrawal_implications`, `list_closed_purposes` |
| `PURGE` | `list_purge_requests`, `update_purge_status` |

This is enforced today, not aspirational - request only the scopes your integration actually needs when your fiduciary's admin issues your App's key. A processor that only validates consent, for instance, needs `READ` alone.

### Website consent widget

For a website App, the CMS hosts the consent banner and preference centre. For anonymous visitors the website adds a script tag and needs no API key and no backend. For [signed-in users](#signed-in-users-in-the-widget) its backend makes one call.

```html
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>

<!-- held back until the purpose may run -->
<script type="text/plain" data-consent-category="purpose_analytics" src="analytics.js"></script>

<!-- opens the preference centre; without such an element the widget shows its own button -->
<a href="#" data-dpdp-open>Cookie settings</a>
```

`data-lang` sets the starting language; otherwise the page's `<html lang>`, then the browser's. `window.DPDPConsent` offers `open()`, `getPreferences()`, `hasConsent(id)`, `onChange(fn)` and `renderNotice(element)`; the event `dpdp:consent` fires when what may run changes. The script is loaded with `defer`, so use these from deferred scripts or after `DOMContentLoaded`. A working site is in [`examples/integration/website-widget`](../../examples/integration/website-widget/).

How it behaves:

- A "yes" runs a script only once the CMS has recorded it. An "off" applies at once, reloading the page if the script had run, and clears the cookies and storage keys listed for the purpose in the widget settings (not `HttpOnly` or other-domain cookies). Unsent saves are retried.
- Current choices are fetched before gated scripts run. If the CMS does not answer in about 2 seconds, a copy it confirmed within the last 24 hours is used; otherwise optional scripts stay blocked. Purposes not based on consent still run.
- The browser keeps the widget script for an hour and may use that copy for a further day while fetching a new one. If the CMS is unreachable and the browser has no usable copy, the widget does not start and **no** gated script runs.
- Deactivating the widget or removing a web address looks like an outage to a browser that already holds a choice: it can go on using that copy for up to 24 hours.
- Content Security Policy: allow the CMS in `script-src` and `connect-src`; add the logo's host to `img-src` if you set one. No `unsafe-inline` is needed. A `nonce` on a held-back script is carried over.

#### Setting it up, and the API behind it

Set-up: the administrator makes the App a website with its web addresses; the DPO links its visitor purposes under **App Purposes**, opens **Widget setup**, fills in any missing labels, previews, activates (declaring that the site is not directed at children) and copies the script tag. Every language of the policy needs the widget's interface labels, from the policy or the setup page.

The same can be done through `/api/v1/admin/widget`: `get_widget`, `save_widget`, `preview_widget`, `activate_widget` (`"not_directed_at_children": true`), `deactivate_widget` and `get_snippet`.

**Anonymous visitor retention** is off unless the DPO sets a period (at least 365 days). Visitors with no save or visit for that long are then deleted daily with their consent records; a returning browser is asked again. If you keep visitor IDs elsewhere, expect them to stop resolving.

The browser calls `POST /api/v1/widget/<app_id>` with `Content-Type: application/json` from a listed address:

| `_func` | Request | Answer |
|---|---|---|
| `get_config` | `language` (optional); header `X-Widget-Token` if held | `policy` (linked purposes only), `branding`, `cleanup`; with a token, `visitor`: choices, `needs_answer`, a renewed token |
| `record_consent` | `choices: [{"purpose_id","granted"}]`, `policy_version`, `action` (`accept_all`, `essential_only`, `preferences`), `request_id` (new for each save, 16-64 characters), `language`; header `X-Widget-Token` after the first save | `choices`, `withdrawn`, `visitor_token` |
| `get_consent` | header `X-Widget-Token` | `choices`, `policy_version`, `needs_answer` |
| `transfer_visitor` | `visitor_token`; header `X-Widget-Token` with the **user** token | `copied`, `withdrawn`, the user's `choices`, `needs_answer` |

With a user token the same functions serve the signed-in user: `get_config` returns the signed-in notice, `user` (with `guardian_required`) in place of `visitor`, and in `policy` the `pairs` (visitor purpose to signed-in purpose) and `also_runs` (visitor purposes not based on consent). No token is returned.

```bash
curl -X POST https://cms.example.com/api/v1/widget/<app_id> -H 'Origin: https://www.example.com' -H 'Content-Type: application/json' \
  -d '{"_func":"record_consent","choices":[{"purpose_id":"purpose_newsletter","granted":true}],"policy_version":"1.0","language":"en","action":"preferences","request_id":"a-new-random-value-0001"}'
```

- The server creates the visitor on the first save. Keep `visitor_token`; a lost token means a new visitor.
- Only consent purposes take a choice. Switching a "yes" off is a withdrawal, and is accepted even on an old `policy_version`; other changes on an old version get `409`.
- If a save mixes a withdrawal with something refused, the withdrawal is applied and the answer carries the refusal's status with `success: false` and `withdrawn`.
- `401`: drop the token and start again. `403`: not available for this address, purpose or function. `429`: slow down.
- The origin check stops other websites using a visitor's browser. It cannot stop a script outside a browser from sending a listed origin, so treat anonymous records as weak evidence.

#### Signed-in users in the widget

Set-up: the DPO also links the App's **signed-in** policy, pairs its consent purposes with visitor purposes, and ticks **Signed-in users** on the setup page (`"audiences": ["visitor", "signed_in"]`). Then:

1. When your server renders a page for a signed-in user, it calls the client API with the App's key (`WRITE`). The secret stays on the server.

```json
{ "_func": "issue_widget_token", "user_id": "c-98a7b6c5" }
```

2. The page carries `data-signed-in` on the widget's tag and passes the returned `widget_token` (valid for 30 minutes) to the widget, from a deferred script or on `DOMContentLoaded`:

```html
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" data-signed-in defer></script>
<script src="signed-in.js" defer></script>
```

```js
// signed-in.js
window.DPDPConsent.identify(userToken);
document.addEventListener('dpdp:identify', fetchAFreshTokenAndCallIdentify); // the token expired
```

3. At sign-out call `window.DPDPConsent.reset()`, on the page shown after signing out or just before leaving.

- Do this on **every** page you render for a signed-in user. A page without it treats the browser as a visitor. A single-page application may instead call `identify` when the user signs in.
- Issue a token only for the user you have authenticated: whoever holds it can read and change that user's choices through the widget.
- Choices made as a visitor are copied to the user without a prompt, for paired purposes only:

| The user has | The visitor chose | Result |
|---|---|---|
| No answer | On or off | Copied |
| On | Switched that purpose off in the preference centre, more recently | Off (a withdrawal) |
| On | "Essential only" or reject all | Stays on |
| Off | On | Stays off |

- A copied "yes" keeps its original collection date. The new record has `capture_mechanism: TRANSFERRED_FROM_VISITOR` and names the visitor record, policy version and language. It does not show that the user saw the signed-in notice.
- The user is asked only about purposes still unanswered. While signed in, the user's record governs, including changes made in your app or through the API, from the next page load.
- A tag held back for a visitor purpose also serves the signed-in user, through the paired purpose.
- **Shared computers:** one person's visitor choices can be copied to the next person who signs in.
- **Children:** for a user stored as a minor nothing is copied and only withdrawals are taken; the widget points to your guardian process.

**With your own interface** (an App linked for both audiences), copy with one call; the same table applies. `anonymous_user_id` must hold consent under the visitor policy, and can afterwards be copied only to the same user. Send `"switched_off_individually": true` with a "no" in `record_consent` when the person turned that one purpose off themselves; without it a user's "yes" is never taken away.

```json
{ "_func": "transfer_visitor_consent", "anonymous_user_id": "web-visitor-123", "user_id": "c-98a7b6c5" }
```

## 4. Routing

Each resource is one endpoint; which operation runs is chosen by the `_func` field in the JSON body, not the URL path:

| Resource | Endpoint |
|---|---|
| Policy | `POST /api/v1/client/policy` |
| Consent | `POST /api/v1/client/consent` |
| Grievance | `POST /api/v1/client/grievance` |
| Notification | `POST /api/v1/client/notification` |
| Compliance (purge) | `POST /api/v1/client/compliance` |

Always call the base path shown above. Anything appended after it (e.g. `/api/v1/client/consent/validate`) is parsed but discarded by the router - it has no effect on which function runs, and only `_func` in the body decides that. Don't rely on a trailing path segment to route your request.

## 5. Consent Collection

### Choosing the principal ID

`user_id` is whatever your application sends. **Do not use email addresses or phone numbers as the principal ID.** Send an opaque ID from your own system, such as a customer number or a UUID, and keep the link to the person in your own database.

**Prefix the ID with the kind of principal.** The CMS identifies a principal by the ID together with the fiduciary, so two systems that both have a "1234" would silently share one consent record. A short, fixed prefix per kind keeps them apart:

| Kind of principal | Example |
|---|---|
| Customer | `c-1234` |
| Employee | `e-2345` |
| Patient | `p-3455` |

- **One person, two kinds, two principals.** Someone who is both a customer and an employee is treated as two principals (`c-1234` and `e-2345`), each with their own consent history. That is deliberate: what a person agreed to as a customer says nothing about their employment.
- **Keep the prefix neutral.** The ID appears in plain text in the database, the audit trail and webhook payloads, so it must not reveal anything sensitive. A prefix such as `p-` for "patient" tells anyone who sees a log line that the person is a patient. Where the kind itself is sensitive, use an arbitrary code that only you can read (for example `x7-3455`).
- **Decide the format once.** Use the same case and delimiter every time (matching is exact), and never change it later: it cannot be changed without breaking the consent history.
- **Nothing identifying in it.** No names, email addresses, phone numbers or national ID numbers, in the prefix or the rest.
- The ID is stored in the consent records, the audit trail, webhook payloads and exports. An opaque ID does not identify anyone by itself, so a leaked copy of the CMS data reveals far less. It is still personal data, because you can link it to a person, which is why the database disk and its backups must be encrypted (see the [Production Deployment Guide](production-deployment-guide.md)).
- Anywhere this guide shows `user_id`, `child_principal_id`, `guardian_principal_id` or `authenticated_user_id`, the value is this opaque ID.
- Use a **different ID for each persona** of the same person, for example one as a customer and another as an employee. The CMS holds one current consent record per ID.
- The CMS does not check the format, so existing integrations keep working. This is a recommendation to follow for new ones.

### Dates on each purpose

Each entry in a stored record's `data_point_consents` carries two server-set dates (values you send are ignored):

- `changed_at`: when the answer for that purpose last changed.
- `collected_at`: when the current "yes" was first given. Saving the same "yes" again, changing another purpose or withdrawing does not move it; a "yes" after a withdrawal starts a new one. A purpose never granted has none, and no `consent_expiry`.

For retention counted from collection, `consent_expiry` is `collected_at` plus the period, so re-sending an unchanged "yes" does not extend it. The retention job uses the period of the active RoPA entry for that purpose in that policy, else the policy's own. Once a purpose has lapsed, a stored `consent_expiry` later than its due date is brought back to that date, and `validate_consent` refuses it.

### Personas

A policy names the people it covers in `data_subject_categories`. Each fiduciary keeps a list of valid values (the DPO maintains it under **Settings**; it starts with `visitor`, `customer` and `employee`). Saving a draft with another value returns `warnings`; submitting it is refused. A policy must name at least one persona, and a persona may belong to only one active policy.

### Legal basis of a purpose

Each purpose in a policy may say what it rests on: `"legal_basis_type": "consent"`, `"legitimate_use"` or `"legal_obligation"`. Missing means consent. The free-text `legal_basis` is only for people to read. For a purpose not based on consent:

* show it for information, with no switch;
* do not send a choice for it (a linked App and the wallet are refused with it);
* do not gate the processing on `validate_consent`, which returns `consent_granted: false` with `reason: NOT_CONSENT_BASED`.

### Knowing when to ask again

With an App key, `get_active_consent` adds `reconsent` to the record:

```json
"reconsent": {
  "active_policy_version": "2.0",
  "needs_answer": [ { "purpose_id": "purpose_analytics", "why": "CHANGED" } ]
}
```

Ask only about the purposes listed, and only when the list is not empty. `why` is `NOT_ANSWERED` (no choice yet), `CHANGED` (the purpose differs, in some language, from the version answered) or `ASK_EVERYONE_AGAIN` (the DPO asked for it; `ask_again_reason` says why). Recording a choice for a purpose answers it. Until then, do not start processing for a purpose that is new or changed; one listed as `ASK_EVERYONE_AGAIN` is unchanged and may continue. `validate_consent` does not apply this for you.

* A `404` means there is no record: every consent purpose needs an answer.
* Pass `policy_id` if your users can hold consent under more than one policy. `reconsent` is left out when the record returned is not for one of a linked App's policies.

### Apps linked to purposes

The DPO can link your App to a policy and a list of its purposes (**DPO console -> App Purposes**). Until then nothing changes. Once linked, calls made with that App's API key behave as follows; you send nothing extra, because the CMS identifies the App from the key.

| Call | Linked App |
|---|---|
| `get_policy`, `get_active_policy` | The linked policy, with `data_processing_purposes` in every language limited to your purposes. Another policy is `403` |
| `list_active_policies` | Only the linked policies |
| `record_consent` | A purpose you are not linked to, or another policy, is `403` and nothing is recorded. Purposes you do not name keep their earlier choice |
| `link_user` | `409` if the visitor's consent is under a policy your App is not linked to |
| `issue_widget_token`, `transfer_visitor_consent` | For a website App linked for both audiences: [signed-in users](#signed-in-users-in-the-widget) |
| `get_active_consent` | Says which of the App's purposes need an answer (below) |
| `withdraw_consent`, `erasure_request`, `validate_consent` and other reads | The same as for any App |

A website App may be linked twice, for visitors and for signed-in users. `get_active_policy` then needs `audience`:

```json
{ "_func": "get_active_policy", "fiduciary_id": "<uuid>", "jurisdiction": "IN", "audience": "visitor" }
```

A single screen can ask for fewer purposes with `"purpose_ids": ["purpose_a", "purpose_b"]`; every one must be linked. A new policy version does not add purposes to your App until the DPO chooses them. Purge requests are sent to every App linked to the purpose, as well as to those that have called `validate_consent` for it.

**One ID per persona is enforced.** For every App, linked or not, a call that records consent is refused (`409`) when the ID holds a current "yes" under another active policy. Use a different ID for each persona. If the other policy has been archived, the save is accepted.

### Get Active Policy

```json
{ "_func": "get_active_policy", "fiduciary_id": "<uuid>", "jurisdiction": "IN" }
```

Both fields are required - this is the one call where you must pass `fiduciary_id` explicitly, since it's how the caller identifies whose policy to fetch. Returns the currently published policy content (multilingual purposes, data categories, etc.) for rendering notice.

### Get a Specific Policy Version

```json
{ "_func": "get_policy", "policy_id": "p4" }
```

For archival/audit view of a specific past version, rather than the live one. `version` is optional: if you leave it out, the policy's live (`ACTIVE`) version is returned, even while a draft or a version under review exists next to it. If nothing is live, the policy's only non-archived version is returned, and if it has none or several you get a `400` asking you to name one. A policy has only one live version at a time. Policy versions are mandatory and dotted-numeric (for example `1.0` or `2.1.3`).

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

Required: `user_id`, `policy_id`, and `data_point_consents` (each entry requires `data_point_id`, `consent_granted`, `purpose_agreed_to`, `timestamp_updated`). Everything else is optional context.

**Policy version:** every consent record is stamped with the policy's currently `ACTIVE` version, and that version is part of the evidence certificate. Send `policy_version` as the version your UI actually showed the principal (it is the `version` returned by `get_active_policy`). If it is omitted or blank, the active version is used. If it is present but is not the active version - for example the DPO published a new version while the principal was reading the notice - the call is rejected with `409 Conflict` and the message names both versions; re-fetch the active policy, show it, and ask again. A policy with no active version returns `400`.

**One purpose, or some purposes:** you do not have to send every purpose. Name only the ones you are asking about, for example a purpose added by a new policy version:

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

The call changes the purposes it names and keeps the principal's other choices from their active record for this policy. Each kept choice is marked with `carried_from_record_id` and `given_under_policy_version`, so the new record shows what was agreed and under which version; a kept choice keeps its original expiry. `purposes_carried_over` in the response says how many were kept. Things to know:

* A purpose you never sent is **not consent** (`validate_consent` returns not granted). Leaving a purpose out does not withdraw it either: to withdraw, send `consent_granted: false` for it, or use `withdraw_consent` with `purpose_ids`.
* Choices for purposes the policy no longer declares are dropped, and nothing is carried over from a record for a different policy.
* An unknown purpose, a repeated one, a missing `consent_granted`, or an empty list is refused with `400`. A closed purpose cannot be granted (`403`).
* A principal with no earlier consent gets a record holding just the purposes you sent.

**Gotcha:** whatever you send for `consent_status_general` is ignored - the server always records `CONSENT_GIVEN` for this call. Don't rely on that field to represent a partial/declined state; per-purpose grant/deny lives in `data_point_consents`.

### Minors (children)

If the principal is a child, **your application is responsible** for collecting verifiable parental consent and telling the CMS: call `record_parent_consent` (this is what marks the principal as a minor; `link_user` ignores age fields), then send the resulting `verification_log_id` with every `record_consent` for that child. The guardian's verification can take days, so the child's consent is accepted **before** it arrives: send `is_minor: true` with `record_consent`. The CMS records the principal as a minor with verification pending, and `validate_consent` returns `consent_granted: false` with `reason: GUARDIAN_VERIFICATION_PENDING` until `record_parent_consent` verifies the guardian; from then the same consent validates, with no need to record it again. Always call `validate_consent` before processing, and do not process on a refusal. The consent also shows in the Minor Consent Audit as "Missing reference" until you record it again with the `verification_log_id` (name any one purpose; the others stand). The CMS records the reference and lets the DPO audit it; it does not verify age or guardians, and it cannot know a child your application never declares. The full flow, the audit view and the limits are in the [Parental Consent Guide](parental-consent-guide.md).

### Link Identity

```json
{
  "_func": "link_user",
  "anonymous_user_id": "data_principal_xyz123",
  "authenticated_user_id": "c-98a7b6c5"
}
```

Consolidates an anonymous pre-login session's consent history onto the authenticated account ID, once the user logs in.

Both IDs must hold their consent under the same policy. If the anonymous ID's current consent is under another policy than the account's, the call is refused with `409 Conflict` and nothing changes.

## 6. Processing & Validation

### Validate Consent

```json
{ "_func": "validate_consent", "user_id": "c-98a7b6c5", "required_purpose_id": "purpose_marketing_offers" }
```

Lightweight boolean-style check for whether a specific purpose is currently granted - call this from your processor before acting on the data, not just once at collection time. Every successful validation is recorded (`consent_validations` table); this record is what later determines which Apps get notified when that principal's data needs to be purged (see section 8).

## 7. User Rights & Dashboard

### Get Active Consent State

```json
{ "_func": "get_active_consent", "user_id": "c-98a7b6c5" }
```

Full current consent state for a principal - drives a rights/preference dashboard.

### Withdraw Consent

```json
{ "_func": "withdraw_consent", "user_id": "c-98a7b6c5", "reason": "" }
```

`reason` is optional. You do not pass `fiduciary_id` - it's resolved from your API key.

### Erasure Request

```json
{ "_func": "erasure_request", "user_id": "c-98a7b6c5", "reason": "" }
```

Same shape as `withdraw_consent`; only the `_func` value differs, and the server-side handling is what diverges (see section 8 - this is not an immediate purge).

### Access and correction requests, nominations, and closed purposes

`submit_rights_request` (`type` `ACCESS` or `CORRECTION`, `description`), `get_rights_request`, `list_user_rights_requests`, `create_nomination`, `list_nominations`, `revoke_nomination`, `get_withdrawal_implications` (`policy_id`, optional `purpose_ids`) and `list_closed_purposes` are available to your App's key. The first six go to `/api/v1/client/rights`; `get_withdrawal_implications` goes to `/api/v1/client/consent`. The fiduciary always comes from your key. What each does, and what the CMS deliberately does not do (for example it holds no personal data values for an access request, and a nomination grants the nominee no access) is in [Access and correction requests](../security/rights-requests.md) and [Nominations and purpose lifecycle](../security/nominations-and-purpose-lifecycle.md).

A granted purpose that the DPO has closed is refused by `record_consent` with `403`. You may send consent for some purposes only, or one: the call changes the purposes it names and keeps the principal's other choices (see [Consent capture](../security/consent-capture.md)). A minor's consent is accepted before the guardian's verification arrives; send `record_parent_consent` when it does.

`erasure_request` now needs an existing consent record for the principal (`404` if there is none).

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

`type`, `subject`, and `description` are required on submit; `attachments` and `language` are optional.

## 8. Erasure Requests and the Purge Lifecycle

`erasure_request` does **not** synchronously create a purge request. It:

1. Deactivates the principal's current consent record and inserts a new one marking the erasure request.
2. Resets an internal flag that queues the principal for the nightly Consent Expiry Service (CES) batch job.

The actual `purge_requests` rows - and the `purge_request_created` webhook, and the entries that show up when you poll `list_purge_requests` - are created later, when that nightly batch runs (up to ~24h later, not immediately). For each purpose the principal had consented to, CES looks up which Apps previously called `validate_consent` for that purpose and creates a purge request targeting each one; a purpose no App ever validated still gets a purge request recorded (with no App attached) so the DPO isn't blind to it, but no App is notified since none is linked.

Design accordingly: don't build an integration that expects `erasure_request` to trigger an immediate downstream purge call. From here, the flow is identical to what's already documented in the [Webhook Integration Guide](webhook-integration-guide.md) and [Client Polling Integration Guide](polling-integration-guide.md) - `PURGE_INITIATED` → your App fetches or receives the request → you purge in your own system → `update_purge_status`.

## 9. Confirming Purge Status

```json
{
  "_func": "update_purge_status",
  "id": "4ab8acb4-1cd6-4234-a981-01ceb23101a5",
  "status": "PURGE_COMPLETED",
  "details": ""
}
```

`id`, `status`, and `details` are all required. Meaningful `status` values (matching what the DPO Console itself offers): `PURGE_IN_PROGRESS`, `PURGE_COMPLETED`, `PURGE_FAILED`, `PURGE_CANCELLED`, `LEGAL_HOLD_APPLIED`.

`LEGAL_HOLD_APPLIED` from your App is a **report** that you must keep the data because of a legal obligation of your own (for example tax records): send `details` saying which (at least 10 characters). The DPO is told and sees your explanation; the purge request is **not** suspended and its status does not change, so keep reporting its status as usual. Only the DPO can place a legal hold.

`PURGE_CANCELLED` means the erasure request was withdrawn before the purge ran (for example the Data Principal changed their mind). It is normally set by the DPO from the console, not by an integration. If your App receives a `purge_request_status_updated` event (or sees the status when polling) with `PURGE_CANCELLED` for a request it has not yet purged, it must not purge. A cancelled request no longer matches the `PURGE_INITIATED` filter, so apps polling `list_purge_requests` for `PURGE_INITIATED` simply stop seeing it. Do not set `PURGE_CANCELLED` on a request that is already `PURGE_COMPLETED`: the data is gone, and the record should show that.

**Rules (v0.6):** the purge must belong to your App (otherwise `403`), `status` must be a known value, and a purge that is `PURGE_COMPLETED` or `PURGE_CANCELLED` is final (`409` on any later change). Through an API key you can report `PURGE_IN_PROGRESS`, `PURGE_COMPLETED` and `PURGE_FAILED`, and report a legal obligation with `LEGAL_HOLD_APPLIED` (see below); cancelling is the DPO's decision. Who confirmed it and when are recorded from your key, never from the request. You may add `records_affected` (a whole number): it is stored and shown to the DPO as **your claim**, since the CMS cannot count records in your systems.

Each purge request has an `action`, `ERASE` for every new purge. A purge created earlier may carry `DE_IDENTIFY`: for those, de-identify the data instead of deleting it, then confirm as usual. A purge for a principal under a legal hold is not released to you until the hold ends.

## 10. Notification & Purge Polling/Webhooks

Once you've called `validate_consent` or `erasure_request`, ongoing notification and purge-request delivery is covered separately - see the [Webhook Integration Guide](webhook-integration-guide.md) for push delivery and the [Client Polling Integration Guide](polling-integration-guide.md) for the reliable polling alternative (`list_notifications`, `mark_notification_read`, `list_purge_requests`).
