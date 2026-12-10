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
| `WRITE` | `record_consent`, `record_parent_consent`, `link_user`, `withdraw_consent`, `submit_grievance`, `mark_notification_read`, `erasure_request`, `submit_grievance_feedback`, `upload_grievance_attachment`, `submit_rights_request`, `create_nomination`, `revoke_nomination` |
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
- The widget and a website's own banner (its API key) are switched on and off separately: in **DPO console -> Apps -> Manage** the website's first screen offers both routes, each with its own set-up steps and its own **Deactivate**. To move to your own banner, activate the own-banner route, then deactivate the widget; to move back, activate the widget and deactivate the own-banner route.
- Deactivating the widget or removing a web address looks like an outage to a browser that already holds a choice: it can go on using that copy for up to 24 hours.
- Content Security Policy: allow the CMS in `script-src` and `connect-src`; add the logo's host to `img-src` if you set one. No `unsafe-inline` is needed. A `nonce` on a held-back script is carried over.

#### Setting it up, and the API behind it

The widget shows the live policy of the persona `online_visitor`, **in full**: to keep a purpose off the banner, leave it out of that policy. There is one such policy per organisation, and it names no other persona. A website App is not linked to purposes.

Set-up: the administrator makes the App a website with its web addresses; the DPO publishes the `online_visitor` policy, then opens **Apps**, chooses **Manage** on the App's row, **Set up widget** under **Hosted widget**, and follows the steps: notice, website details (look and cookies to clear; a downloadable questionnaire collects them from the web team), languages, retention, preview and activate (declaring that the site is not directed at children), then copies the script tag. The widget cannot be activated without that policy. Every language of it needs the widget's interface labels, from the policy or the setup page.

The same can be done through `/api/v1/admin/widget`: `get_widget`, `save_widget`, `preview_widget`, `activate_widget` (`"not_directed_at_children": true`), `deactivate_widget` and `get_snippet`.

**Anonymous visitor retention** is off unless the DPO sets a period (at least 365 days). Visitors with no save or visit for that long are then deleted daily with their consent records; a returning browser is asked again. If you keep visitor IDs elsewhere, expect them to stop resolving.

The browser calls `POST /api/v1/widget/<app_id>` with `Content-Type: application/json` from a listed address:

| `_func` | Request | Answer |
|---|---|---|
| `get_config` | `language` (optional); header `X-Widget-Token` if held | `policy`, `branding`, `cleanup`; with a token, `visitor`: choices, `needs_answer`, a renewed token |
| `record_consent` | `choices: [{"purpose_id","granted"}]`, `policy_version`, `action` (`accept_all`, `essential_only`, `preferences`), `request_id` (new for each save, 16-64 characters), `language`; header `X-Widget-Token` after the first save | `choices`, `withdrawn`, `visitor_token` |
| `get_consent` | header `X-Widget-Token` | `choices`, `policy_version`, `needs_answer` |

```bash
curl -X POST https://cms.example.com/api/v1/widget/<app_id> -H 'Origin: https://www.example.com' -H 'Content-Type: application/json' \
  -d '{"_func":"record_consent","choices":[{"purpose_id":"purpose_newsletter","granted":true}],"policy_version":"1.0","language":"en","action":"preferences","request_id":"a-new-random-value-0001"}'
```

- The server creates the visitor on the first save. Keep `visitor_token`; a lost token means a new visitor.
- Only consent purposes take a choice. Switching a "yes" off is a withdrawal, and is accepted even on an old `policy_version`; other changes on an old version get `409`.
- If a save mixes a withdrawal with something refused, the withdrawal is applied and the answer carries the refusal's status with `success: false` and `withdrawn`.
- `401`: drop the token and start again. `403`: not available for this address, purpose or function. `429`: slow down.
- The origin check stops other websites using a visitor's browser. It cannot stop a script outside a browser from sending a listed origin, so treat anonymous records as weak evidence.

#### Signed-in users

The widget serves visitors only. Collect the consent of signed-in users in your registration and account pages, under the policy for their persona (customer, patient and so on), with the [client API](#5-consent-collection) or an App linked to that policy. Visitor choices are not copied to the account.

#### Google Tag Manager and Google Consent Mode

Many sites load analytics and advertising tags through Google Tag Manager (GTM). The widget can tell Google tags what each visitor chose, using **Google Consent Mode**, so that those tags wait for consent and stop when it is withdrawn. It is optional and switched on per website. A site that does not use it sees no change.

**DPO (CMS console only).** Under **Apps -> Manage -> Set up widget**, the **Google tags** step: tick that the website uses Google tags, then for each purpose tick the Google consent types it controls (`analytics_storage`, `ad_storage`, `ad_user_data`, `ad_personalization`, `functionality_storage`, `personalization_storage`, `security_storage`), or tick "No Google signal". Nothing is chosen for you. A type is granted only when every purpose ticked for it is on; a type no purpose controls stays denied; security storage is granted unless you tick it. The table below the mapping shows what Google would be told for Accept all, Reject all and each purpose alone. The **Embed code** step then shows the instructions below.

**Web person, route 1: the Tag Manager template (no change to the website's pages).** The site must already carry the standard Tag Manager snippet. In Tag Manager (tagmanager.google.com), on the site's container:
1. Templates, New, import the template the console offers (`/widget/v1/gtm/dpdp-consent-template.tpl` on your CMS).
2. Add a tag of that type with the CMS address and the App ID (both are shown in the console), and fire it on **Consent Initialization - All Pages**. It sets every type to denied, then loads the adapter and the widget.
3. For each existing tag, under Advanced Settings, Consent Settings, require the Google consent types it needs. Google's own tags already check theirs. Other tags need "Require additional consent for tag to fire".
4. Give each of those tags a **Custom Event** trigger for `dpdp_consent_update`, as well as any other trigger. A tag that fires only on All Pages is tried once, while consent is still denied, and is not tried again by itself.
5. Submit and **Publish** the container (a saved but unpublished container contains no tags), then test in Preview mode, in a clean browser with ad blockers off. Google caches a published container for a few minutes.

**Web person, route 2: edit the pages instead.** Put the adapter before the widget and before the Tag Manager snippet (the console's Embed code step gives these lines with the App ID filled in):

```html
<script src="https://cms.example.com/widget/v1/adapters/google.js"></script>
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
<!-- the site's Google Tag Manager snippet -->
```

Do not use the template and these tags on one page.

**What reaches Google.** At once, `consent default` with every type `denied` (security storage `granted`) and `wait_for_update: 500`. When the widget knows the choices, and each time they change, `consent update` with the mapped types, and the `dataLayer` event `dpdp_consent_update` with `{dpdp_consent: {<purpose id>: true|false}}`. The widget's own rules hold: a "yes" is sent only after the CMS has recorded it, an "off" applies at once, and if the CMS cannot be reached and no choice confirmed within 24 hours is held, nothing is granted.

**Limits.** The CMS records what the visitor chose; the site's tags must respect it. A tag that ignores Consent Mode, and non-Google tags without their own consent setting in Tag Manager, are not controlled by this. A script that has already run cannot be un-run: Google tags stop on the next event, and a page reload removes the rest. Server-side Tag Manager receives the signals, but what it does with them is for the organisation to enforce and log. The widget is not a Google-certified consent management platform, and it does not detect children: the DPO's declaration at activation says the website is not directed at them. Keep a list of every tag in the container and the consent setting each has: the CMS does not scan for tags. The web team questionnaire asks which tags the container holds.

### The DPO activates your App first

Until the DPO activates the App (**DPO console -> Apps**), every call made with its key is refused with `403` "The DPO has not activated this App yet." Activate first, then connect:

| App type | What the DPO does |
| --- | --- |
| Website | Chooses the route: the **hosted widget** (sets it up and activates it, no API key needed) and/or the **own banner** behind your backend (activates the App, which switches its API key on). Each is switched on and off separately |
| Walk-in desk | Reviews the `offline_visitor` policy and activates |
| Mobile, other | Chooses the policy and purposes, then activates |

If the DPO deactivates the App, `record_consent`, `record_parent_consent` and `link_user` are refused. Withdrawals, erasure requests, purge requests and confirmations, and reads keep working. A website may use the widget, its own banner, or both, and the organisation can move from one to the other whenever it chooses: activating or deactivating the widget never changes whether the API key works, and the other way round. Changing an App's type takes the activation away (and, for a website or walk-in desk, drops its purpose link). Apps already connected at the upgrade stay active and are shown to the DPO as not reviewed.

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

A policy names the people it covers in `data_subject_categories`. Each fiduciary keeps a list of valid values (the DPO maintains it under **Settings**; it starts with `online_visitor`, `offline_visitor`, `customer` and `employee`; the two visitor personas are built in and cannot be removed). Saving a draft with another value returns `warnings`; submitting it is refused. A policy must name at least one persona, and a persona may belong to only one active policy. A visitor persona takes a policy of its own.

### Withdrawal route and Board statement in the notice

Every language block of a policy carries `withdrawal_info`, `links.withdraw_consent_url` and `board_complaint_info` (DPDP s.5(1) and Rules r.3(c)); the CMS refuses to send a version for review without them. `get_policy` and `get_active_policy` return them with the rest of the notice. Wherever your App asks for consent, show the withdrawal text with its link, and the Board statement. The page at `withdraw_consent_url` must let the principal withdraw as easily as they consented: one screen, no extra sign-ups. Call `withdraw_consent` from it. The hosted widget and the rights dashboard already show them.

### Legal basis of a purpose

Each purpose in a policy says what it rests on: `"legal_basis_type": "consent"`, `"legitimate_use"` or `"legal_obligation"`. A new policy version must set it on every purpose; in versions approved before this rule, missing means consent. A purpose not based on consent also names its DPDP Act s.7 clause in `legitimate_use_clause` (`7(a)` to `7(i)`) and says why in `legitimate_use_justification`. The free-text `legal_basis` is only for people to read. For a purpose not based on consent:

* show it for information, with no switch;
* do not send a choice for it (a linked App and the wallet are refused with it);
* do not gate the processing on `validate_consent`, which returns `consent_granted: false` with `reason: NOT_CONSENT_BASED`;
* after an erasure request, expect a purge request for a `7(a)` purpose (data the principal gave voluntarily), but not for the other clauses. See [section 8](#8-erasure-requests-and-the-purge-lifecycle).

### Knowing when to ask again

![Re-consent process](../images/reconsent-process.png)

The diagram shows the whole flow: the DPO activates a version, the CMS sends one webhook, and your application asks again, using `get_active_consent` (and `validate_consent` before processing). Source: [`reconsent-process.svg`](../images/reconsent-process.svg).

With an App key, `get_active_consent` adds `reconsent` to the record:

```json
"reconsent": {
  "active_policy_version": "2.0",
  "needs_answer": [ { "purpose_id": "purpose_analytics", "why": "CHANGED" } ]
}
```

Ask only about the purposes listed, and only when the list is not empty. `why` is `NOT_ANSWERED` (no choice yet), `CHANGED` (the purpose differs, in some language, from the version answered) or `ASK_EVERYONE_AGAIN` (the DPO asked for it; `ask_again_reason` says why). Recording a choice for a purpose answers it. Until then, do not start processing for a purpose that is new or changed; one listed as `ASK_EVERYONE_AGAIN` is unchanged and may continue. `validate_consent` does not apply this for you.

* A `404` means there is no record: every consent purpose needs an answer.

`validate_consent` carries the same signal for the purpose you ask about, when the principal has a consent record:

```json
{ "success": true, "consent_granted": true, "reconsent_needed": true, "reconsent_why": "CHANGED", "active_policy_version": "2.0" }
```

It is only a signal. `consent_granted` still reports the answer the principal gave, so processing is not blocked; showing the consent form again is your application's job. `reconsent_why` and `ask_again_reason` appear only when `reconsent_needed` is `true`.

**One webhook per new version.** When a policy version that asks anyone to answer again goes live, the CMS sends your `NOTIFICATION` webhook a single `policy_reconsent_required` event (see the [Webhook Integration Guide](webhook-integration-guide.md)). It names the policy, the version and the purposes, never a principal: the CMS holds no contact details, so you decide how to reach your principals.
* Pass `policy_id` if your users can hold consent under more than one policy. `reconsent` is left out when the record returned is not for one of a linked App's policies.

### Apps linked to purposes

The DPO can link your App to a policy and a list of its purposes (**DPO console -> Apps**), so that, for example, a lending app and an insurance app each take their own part of the customer policy. Website Apps and visitor policies are not linked. Until then nothing changes. Once linked, calls made with that App's API key behave as follows; you send nothing extra, because the CMS identifies the App from the key.

| Call | Linked App |
|---|---|
| `get_policy`, `get_active_policy` | The linked policy, with `data_processing_purposes` in every language limited to your purposes. Another policy is `403` |
| `list_active_policies` | Only the linked policy |
| `record_consent` | A purpose you are not linked to, or another policy, is `403` and nothing is recorded. Purposes you do not name keep their earlier choice |
| `link_user` | `409` if the visitor's consent is under a policy your App is not linked to |
| `get_active_consent` | Says which of the App's purposes need an answer (below) |
| `withdraw_consent`, `erasure_request`, `validate_consent` and other reads | The same as for any App |

A single screen can ask for fewer purposes with `"purpose_ids": ["purpose_a", "purpose_b"]`; every one must be linked. A new policy version does not add purposes to your App until the DPO chooses them. Purge requests are sent to every App linked to the purpose, as well as to those that have called `validate_consent` for it. Visitor policies (`online_visitor`, `offline_visitor`) are never linked: the App that collects a visitor's consent is implicitly linked to it, and gets the purge requests for it. The administrator makes a reception or kiosk system an App of type **walk-in desk** (`walkin_desk`); like a website it takes no purpose link. Record walk-in consent with that App's own key so that it can be told what to purge.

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

**Tracking and targeted advertising.** A policy may mark a purpose `"child_restricted": true`: it involves tracking, behavioural monitoring or targeted advertising, which may not be done to a child even with a guardian's consent (DPDP s.9(3)). For a child (stored as a minor, sent with `is_minor: true`, or with a `verification_log_id`), `record_consent` refuses a "yes" for such a purpose with `403` and records nothing: send it as not granted, and do not show the child a switch for it. `validate_consent` answers `consent_granted: false` with `reason: RESTRICTED_FOR_CHILD` for a child, even for a "yes" recorded before the principal was known to be a child. Treat it like any other "no": do not track, monitor or target ads at that principal for that purpose. Adults are unaffected.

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

The actual `purge_requests` rows - and the `purge_request_created` webhook, and the entries that show up when you poll `list_purge_requests` - are created later, when that nightly batch runs (up to ~24h later, not immediately). Each has `status: PURGE_INITIATED`, `trigger_event: ErasureRequest` and the `purpose_id` it is for.

**Which purposes get a purge request.** CES takes:

| Purpose | Purge request on erasure? |
|---|---|
| Rests on consent, granted now or withdrawn earlier | Yes |
| Rests on `legitimate_use_clause` `7(a)`: data the principal gave voluntarily | Yes: the right to erasure covers it (DPDP s.12(1)), though the principal never made a choice for it |
| Any other s.7 clause (7(b) to 7(i)) or `legal_obligation` | No: the basis that allows the processing does not end with the request |

For each of those purposes CES finds the Apps that validated, collected or are linked to it, and creates one purge request per App. A purpose with no App still gets a purge request recorded (with no App attached) so the DPO isn't blind to it, but no App is notified.

**Example.** A retail App is linked to `purpose_account_loyalty` (consent), `purpose_personalized_offers` (consent, withdrawn last month) and `purpose_order_fulfillment` (7(a): the address and payment details given to place an order). After the customer's erasure request the App receives three purge requests, one per purpose. The account and offers data can usually go. For the order data, the App erases what it no longer needs and keeps what it must, such as an order not yet delivered or tax records of the sale.

**Keeping data you must keep.** A purge request asks; it does not oblige you to break another law. Under s.8(7) data may be kept while it is still needed for its purpose or where a law requires it. Do not delete that data and do not ignore the request: report it with `update_purge_status`, status `LEGAL_HOLD_APPLIED`, and `details` saying what is kept and why (see [section 9](#9-confirming-purge-status)). Purge everything else and confirm as usual.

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

`LEGAL_HOLD_APPLIED` from your App is a **report** that you must keep the data because of a legal obligation of your own (for example tax records): send `details` saying which (at least 10 characters). For example, for a 7(a) order purpose after an erasure:

```json
{
  "_func": "update_purge_status",
  "id": "9c1e57d2-0b6a-4f0e-8d55-3a2f1c7e6b90",
  "status": "LEGAL_HOLD_APPLIED",
  "details": "Invoices for order 4412 kept 8 years under the CGST Act; delivery address erased."
}
```

The DPO is told and sees your explanation; the purge request is **not** suspended and its status does not change, so keep reporting its status as usual: confirm `PURGE_COMPLETED` once you have erased what you may. Only the DPO can place a legal hold.

`PURGE_CANCELLED` means the erasure request was withdrawn before the purge ran (for example the Data Principal changed their mind). It is normally set by the DPO from the console, not by an integration. If your App receives a `purge_request_status_updated` event (or sees the status when polling) with `PURGE_CANCELLED` for a request it has not yet purged, it must not purge. A cancelled request no longer matches the `PURGE_INITIATED` filter, so apps polling `list_purge_requests` for `PURGE_INITIATED` simply stop seeing it. Do not set `PURGE_CANCELLED` on a request that is already `PURGE_COMPLETED`: the data is gone, and the record should show that.

**Rules (v0.6):** the purge must belong to your App (otherwise `403`), `status` must be a known value, and a purge that is `PURGE_COMPLETED` or `PURGE_CANCELLED` is final (`409` on any later change). Through an API key you can report `PURGE_IN_PROGRESS`, `PURGE_COMPLETED` and `PURGE_FAILED`, and report a legal obligation with `LEGAL_HOLD_APPLIED` (see below); cancelling is the DPO's decision. Who confirmed it and when are recorded from your key, never from the request. You may add `records_affected` (a whole number): it is stored and shown to the DPO as **your claim**, since the CMS cannot count records in your systems.

Each purge request has an `action`, `ERASE` for every new purge. A purge created earlier may carry `DE_IDENTIFY`: for those, de-identify the data instead of deleting it, then confirm as usual. A purge for a principal under a legal hold is not released to you until the hold ends.

## 10. Notification & Purge Polling/Webhooks

Once you've called `validate_consent` or `erasure_request`, ongoing notification and purge-request delivery is covered separately - see the [Webhook Integration Guide](webhook-integration-guide.md) for push delivery and the [Client Polling Integration Guide](polling-integration-guide.md) for the reliable polling alternative (`list_notifications`, `mark_notification_read`, `list_purge_requests`).
