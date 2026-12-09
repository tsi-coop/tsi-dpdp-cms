# Design Note: App Purposes and the Hosted Website Consent Widget

Status: design with implementation plan, 5 December 2026. Requested by partners. Step 1 targets 0.6.x, the rest
0.7. **Steps 1 to 8 are built** (each step in section 14 says how it differs); step 9, the release, is not done.

**Changed on 9 December 2026.** A website has two separate switches, the widget and its own banner (the App's API key, gated by DPO activation). **Apps -> Manage** (`dpo/website.html`) is the first screen offering both; activating the widget no longer activates the App, and deactivating it no longer deactivates the App. Where this note says the widget page is opened from App Purposes or that widget activation switches the App on, read it as this.

**Changed on 7 December 2026.** This supersedes the text below wherever they differ:

- `online_visitor` and `offline_visitor` are built-in personas, each with at most one live policy of its own (`db/35`
  renames `visitor`).
- The widget shows the `online_visitor` policy in full. Website Apps and visitor policies have no purpose links;
  links are for other Apps (for example a lending and an insurance app sharing the customer policy).
- The widget serves visitors only. The signed-in banner, purpose pairing, `issue_widget_token` and
  `transfer_visitor_consent` are removed; websites collect signed-in consent in their own pages. This replaces
  decisions 4, 7, 17 to 19 and 30 and the sign-in parts of later sections.
- Later, if wanted: pre-fill a registration form from the visitor's choices.

Reading order: decisions (section 2), design (3 to 13), implementation plan (14), testing and completion (15,
16), open questions (18) and existing behaviour to fix (19).

## 1. Goal

Each channel of a fiduciary, such as `mainwebsite`, `supportwebsite` or `mobileapp`, is an **App**. The DPO
links an App to a policy and the purposes it uses. The App then gets consent in one of two ways, with the same
purposes and the same rules:

| Route | How | Needs |
|---|---|---|
| **Own interface** (traditional) | The App's backend calls the client API with its key, receives only its purposes, and records choices | API key and secret from the Admin |
| **Hosted widget** (websites) | A web team pastes one `<script>` tag and gets a branded banner and preference centre | No backend proxy |

```html
<script src="https://cms.example.com/widget/v1/consent.js"
        data-app-id="<app id>" defer></script>
```

Today the [reference banner](../../examples/integration/website-consent) needs each site to host the script
and run a proxy that holds the App API key and secret
([integration guide](../guides/website-consent-banner-integration-guide.md)), and every App receives the whole
policy.

## 2. Decisions

| # | Question | Decision |
|---|---|---|
| 1 | What represents a website or mobile app? | An **App**. There is no separate website or site object |
| 2 | Who creates Apps and controls API keys and secrets? | **Admin only.** The Admin also sets the App's type and, for websites, its web addresses |
| 3 | Who decides what an App asks? | The **DPO** links the App to a policy and selected purposes |
| 4 | How many policies per App? | **One**, except a website App, which may link two: a visitor policy and a signed-in policy |
| 5 | Do the purposes apply to Apps that do not use the widget? | **Yes.** The client API returns and accepts only the linked purposes |
| 6 | Does the widget need a key? | **No.** The App ID is a public identifier, not a credential |
| 7 | Anonymous visitors only, or signed-in users too? | **Both** in the first release |
| 8 | One installation serving many client websites? | **Yes.** Each website is an App of its fiduciary |
| 9 | Does switching a purpose off in the widget have the effects of `withdraw_consent`? | **Yes** |
| 10 | How long are anonymous visitor records kept? | **A DPO setting per App** (section 6). The minimum period needs counsel |
| 11 | Purposes with a legal basis other than consent? | Shown as information: no toggle, no consent recorded |
| 12 | Children? | The widget does not take children's consent (section 8) |
| 13 | Languages? | **Every language defined in the linked policy** (section 9) |
| 14 | How are the same user's choices kept consistent across channels? | **One policy per persona**, enforced at publishing, holding all its purposes. Each App uses the purposes it needs (section 3) |
| 15 | Same person in two personas? | The fiduciary sends a **separate opaque ID per persona**. The CMS keeps one current consent record per ID, as today |
| 16 | Website visitors and signed-in users? | **Separate personas**, each with its own policy. Implementers are asked to set them up this way |
| 17 | What happens to visitor choices at sign-in? | **Copied silently** into a new consent record for the user (section 6). No confirmation prompt, to avoid consent fatigue |
| 18 | Shared computers? | Not handled. Accepted risk: one person's visitor choices can be copied to another who signs in on the same browser |
| 19 | Which choices at sign-in can withdraw a user's "yes"? | Only a purpose the visitor **switched off individually**, not "Essential only" |
| 20 | Choices changed away from the browser? | Fetched before gated scripts run; if the CMS is unreachable, a copy confirmed within **24 hours** is used |
| 21 | A new "yes" while the CMS is down? | Takes effect only once recorded. An "off" applies at once |
| 22 | How are persona names kept consistent? | The server checks the policy JSON against a persona list kept by the DPO in Settings |
| 23 | When is consent asked again? | Where a linked purpose changed; the DPO can also choose **"ask everyone again"** for a new version |
| 24 | Existing retention, concurrency and language problems (section 19)? | **All four fixed in 0.6.x**, each confirmed by a test first |
| 25 | Are reads limited to an App's purposes? | **Not in the first release.** To be limited before a key goes to an outside organisation |
| 26 | Which Apps receive purge requests? | **Every App linked to the purpose**, as well as those found today |
| 27 | One ID used under two policies? | **Refused** while the other policy is active (section 3) |
| 28 | While asked again, what keeps running? | Added or changed purposes stop until answered; unchanged ones continue, also under "ask everyone again" |
| 29 | Who closes purge requests for a website with no backend? | **The DPO, in bulk** by App and purpose, with a note of what was done |
| 30 | Is one backend call for signed-in users acceptable? | **Yes** |

**What "signed-in" costs the website.** A browser cannot prove who a user is. For signed-in users of the
widget, the website's backend must make **one** call to obtain a short-lived token (section 6). It is not a
proxy, and anonymous-only sites need no backend work.

**Not in the first release:** rights requests and grievances from the widget, sign-in inside the widget (OTP),
cookie scanning, GTM template, mobile SDKs.

## 3. Policy Model

### One policy per persona

All purposes for a persona, such as customer, are defined in one policy. Each App shows and records **only the
purposes linked to it**.

- A purpose has one ID and one current answer, whichever App asked. `validate_consent` needs no rule for
  conflicts.
- `record_consent` already supports this: purposes not named in a call keep their earlier choice.
- A support website that asks only about support purposes is its own App (`supportwebsite`).
- "Accept all" and "Essential only" change **only the purposes shown**.
- Consent is asked again after a new policy version as described below.
- An anonymous visitor cannot be matched to a user until they sign in.

### Enforcement at publishing

- A persona (`data_subject_categories`) may belong to **one active policy** of a fiduciary. Publishing another
  policy that names it is refused, with the persona and the other policy in the message. A policy may cover
  several personas.
- Checked when a policy is submitted and again when it is activated.
- A policy must name at least one persona.
- Persona IDs are read from the `en` block (the first block if there is none), because some policies translate
  them.
- **Existing overlaps:** policies already active stay active, and new versions of them can be published. Only a
  new overlap is refused. The Policies page lists existing overlaps. Combining them is the DPO's task;
  consents are not moved automatically.

### Asking again after a new version

- By default the widget asks again only about linked purposes that were **added or changed**, in any language,
  since the version the visitor answered.
- When submitting a version, the DPO can instead choose **"ask everyone again"**, with a short reason, for a
  material change the system cannot detect, such as a new processor. It takes effect when the version goes
  live, and also reaches visitors who skipped that version. It is audited.
- The choice is made in the console, not in the policy JSON.
- Until answered, added or changed purposes do not run; unchanged ones continue, also under "ask everyone
  again".

### Persona list

Personas are written into the policy JSON, usually by a technical author. To stop `customer` and `customers`
passing as different personas, each fiduciary keeps a **list of valid persona IDs**, and the server checks the
JSON against it.

- The DPO maintains the list in **DPO Settings**. Changes are audited. A persona used by a policy that is not
  archived cannot be removed.
- It starts with `visitor`, `customer`, `employee` and every persona already used in the fiduciary's policies.
- Saving a draft with an unlisted value in `data_subject_categories` shows a warning. Submitting or activating
  it is refused. The message names the value and lists the valid ones.
- Matching is exact. The block checked is the one used for the one-policy rule (`en`, else the first).
- The policy editor shows the valid values next to the JSON, so the author can copy them.
- A website App's visitor link needs a policy that names `visitor`; its signed-in link, one that does not.
- Active policies are not affected. The console lists look-alike names for the DPO to tidy at a new version.

### One ID per persona

The CMS holds one current consent record per ID. A fiduciary must therefore send a **different opaque ID for
each persona** of the same person, for example one as customer and another as employee.

- Today, if one ID is used under two policies, the later consent silently switches off the earlier one.
- It will instead be **refused**: `record_consent`, and any other function that grants consent, rejects an ID
  that holds current consent under another **active** policy. The message names that policy. Withdrawal is
  still accepted.
- If the other policy is archived, for example because a new policy replaced it, the save is accepted.
- This applies to every App, linked or not. An integration that reuses IDs will start to get errors; the
  release notes will say so.

### Visitors and signed-in users

- The **visitor** is its own persona with its own policy. Signed-in users, such as customers, have another.
- A website with sign-in links both to one App (section 5). A website without sign-in links only the visitor
  policy.
- A purpose meant to carry over at sign-in has its **own ID in each policy** (two live policies cannot share
  one). The DPO **pairs** the visitor purpose with the signed-in purpose when linking the App, with both
  descriptions on screen, and they should describe the same thing.
- Visitor choices are **copied** into the user's own record (section 6). The two records are never merged,
  because a consent under another policy would switch off the user's consent. For the same reason the client
  API `link_user` will refuse to link across policies.
- While signed in, the user's record governs. After sign-out the browser starts as a new visitor.

## 4. Architecture

```
Visitor's browser ──► /widget/v1/consent.js                static file served by the CMS
                 ──► /api/v1/widget/{app_id}               new, unauthenticated-by-design path
App backend      ──► /api/v1/client/...                    API key, limited to the App's purposes
Admin console    ──► /api/v1/admin/app                     Apps, type, web addresses; keys as today
DPO console      ──► /api/v1/admin/app                     policy and purpose link
                 ──► /api/v1/admin/widget                  widget settings, snippet
```

## 5. Apps

### Responsibilities

| Step | Who | What |
|---|---|---|
| 1. Create the App | Admin | Name, type (`website`, `mobile`, `other`) and, for websites, web addresses |
| 2. Issue the API key and secret | **Admin only** | For Apps with a backend, as today |
| 3. Link the App | DPO | A policy and the purposes this App uses; for a website with sign-in, a visitor policy and a signed-in policy |
| 4. Configure the widget (websites, optional) | DPO | Appearance, labels, cookies to clear, retention, preview, activate |
| 5. Generate the code | DPO | Script tag and instructions for the web team |

Existing Apps get the type `other` and no link.

### Web addresses

- Exact list of `https://host[:port]`, set by the Admin. No wildcards.
- `localhost`, and `http` on it, are accepted **outside production only**.
- The Admin's entry is the approval. Ownership is not proven by DNS.
- Removing an address takes effect on the next request.
- They control the widget only. A backend calling with an API key is not restricted by them.

### Purpose link

- A link names a policy ID, not a version, and a list of purpose IDs from it.
- Every App has one link. A website App may have two, marked **visitor** and **signed-in**, with different
  policies.
- On a website App with both links, the signed-in link may **pair** its consent purposes with visitor
  purposes, one to one. Only paired purposes are copied at sign-in (section 6).
- A new policy version does not add purposes to an App. The console flags new purposes for the DPO to decide.
  A purpose removed from the policy drops out of the App.
- Creating, changing and removing a link are audited.
- An App with **no link behaves as today**, so existing integrations do not change.
- Linking an App that is already integrated takes effect at once: calls for other purposes or policies start to
  be refused. The console warns before saving.

### Client API for a linked App

| Function | Behaviour |
|---|---|
| `get_policy`, `get_active_policy` | A linked policy, with the purpose list in **every language** limited to the App's purposes. With two links, `get_active_policy` takes `audience` (`visitor` or `signed_in`). An optional `purpose_ids` narrows the list further, for a single screen. Another policy, or a purpose not linked, is refused |
| `list_active_policies` | Only the linked policies |
| `record_consent` | A purpose not linked, or another policy, is refused. Purposes not named keep their earlier choice. Any other function that grants consent follows the same rule |
| `link_user` | Refused across policies (this applies to every App, linked or not) |
| Any grant for an ID holding consent under another active policy | Refused, for every App (section 3) |
| `transfer_visitor_consent` | New. For an App with both links: copies a visitor's choices to a user (section 6) |
| `withdraw_consent`, `erasure_request` | Unchanged: a withdrawal is never blocked |
| `get_active_consent` | Adds `reconsent`: which of the App's purposes need an answer under the active version (section 3). An unlinked App is told about every consent purpose. No record at all (`404`) means all of them |
| `validate_consent` | Not granted for a purpose that does not rest on consent (section 8) |
| `list_consent_history` and other reads | Unchanged in the first release |

- The CMS identifies the App from the API key; the caller sends nothing extra.
- Only the purpose list is filtered. The rest of the notice is returned as published.
- Console users reading policies are unaffected.
- The reference banner works unchanged: once its App is linked, it receives and records only those purposes.

### Purge requests

Today a purge request goes only to Apps that have called `validate_consent` for the purpose. In addition, it
will go to **every App linked to that purpose**. An App with no backend cannot act on it. The DPO closes those
**in bulk**, selecting an App and purpose and recording a note of what was done. Each request closed is
audited, and requests under a legal hold are left out.

## 6. Widget Visitors and Users

### Anonymous visitor

- On the first `record_consent` the **server** creates the ID (`anon_` + random) and returns it with a signed
  **visitor token** bound to that ID and App.
- The token is kept in the website's `localStorage` and is required to read or change that visitor's consent.
- The widget API never accepts a user ID from the browser.
- Losing the token means a new visitor; the old record stays until retention removes it.
- Without sign-in, nothing connects the visitor to a user.
- Limitation of the first release: each host, such as `www.` and `shop.`, keeps its own visitor.

### Signed-in user

1. When rendering a page for a signed-in user, the website's backend calls the client API with the App's key:
   `issue_widget_token { "user_id": "..." }` (WRITE scope).
2. The CMS returns a **user token**, valid for 30 minutes, bound to that user and App.
3. The page passes it to the widget: `DPDPConsent.identify(token)`.
4. If the widget also holds a visitor token, it calls `transfer_visitor` with both tokens.
5. On sign-out the page calls `DPDPConsent.reset()`.

The App's API secret never reaches the browser.

### Copying visitor choices at sign-in

Copied **silently**, with no prompt. Only consent purposes that the DPO has paired in the App link (section 5) are
copied. For each:

| User has | Visitor chose | Result |
|---|---|---|
| No answer | On or off | The visitor's choice is copied |
| On | **Switched off individually**, more recently | **Off** (treated as a withdrawal) |
| On | Off through "Essential only" or rejecting all | **Stays on** |
| Off | On | **Stays off.** The user can switch it on while signed in |
| Same answer | Same answer | No change |

- "Switched off individually" means the visitor changed that purpose from on to off in the preference centre.
  A bulk button or a default left off does not count. The server keeps this mark on the visitor's choice and
  clears it if the purpose is switched on again. Apps with their own interface set it per purpose in
  `record_consent` (`switched_off_individually`, default false).
- Copying never switches on something the user had switched off.
- The result is a **new record under the signed-in policy**, with capture mechanism
  `TRANSFERRED_FROM_VISITOR` and a reference to the visitor record, its policy version and language. It does
  not claim that the user saw the signed-in notice.
- A copied "yes" keeps the visitor's `collected_at`, so signing in does not restart a retention period.
- The visitor record is not changed. It is kept as the source evidence, outside anonymous retention.
- The visitor token is cancelled after copying, and cleared at sign-out.
- Purposes only in the signed-in policy stay unanswered. The widget asks the user only if such purposes exist;
  copied ones are not asked again.
- Nothing is copied for a user stored as a minor.
- **Accepted risks:** on a shared computer, A's visitor choices can be copied to B; and a "yes" was given
  against the visitor notice, which may differ from the signed-in one (counsel, section 18).

### Current choices before scripts run

A choice can change away from the browser, for example a "no" given in the app. The saved copy in the browser
is therefore checked with the CMS before gated scripts run.

| Visit | Before gated scripts run |
|---|---|
| Anonymous, first visit | Nothing to fetch; scripts stay blocked until a choice |
| Anonymous, returning | Fetch current choices with the visitor token |
| Signed-in | Copy visitor choices if any, then fetch the user's choices |

- `get_config` returns the current choices when a token is sent, so no extra call is needed.
- The CMS wins over the saved copy, except for an "off" still queued in the browser, which stays off.
- The widget cannot know on load that `identify` is coming. A signed-in page sets `data-signed-in` on the
  script tag, and the widget holds gated scripts until `identify` arrives. If it never does, optional scripts
  stay blocked.
- If a choice has turned off after a script has run, the widget clears the listed cookies and reloads.
- A change made elsewhere applies at the next page load or when the tab regains focus, not instantly.

**The 24-hour rule.** The widget waits about 2 seconds for the CMS. If it cannot be reached:

- A saved copy that the CMS **confirmed within the last 24 hours** (returned or accepted) is used.
- An older copy is not trusted: optional scripts stay blocked until the CMS answers.
- A queued "off" applies whatever the age of the copy. Mandatory purposes are unaffected.
- The page itself is never blocked, only gated scripts.
- The period is fixed in the first release. A "no" given elsewhere during an outage can therefore be missed
  for up to 24 hours.

This works only when the website identifies the user. A signed-out browser follows its own visitor choices.
Apps with their own interface must do the same with `get_active_consent` or `validate_consent`, and use
`reconsent` from `get_active_consent` to decide what to ask after a new version; the integration guide says so.

### Retention of anonymous visitors

- A DPO setting in the widget: delete anonymous visitor records after a number of days without activity (a
  save or a returning visit). Blank, the default, keeps them.
- Proposed minimum: 365 days. **Counsel to confirm** the minimum, and whether the retention floor under
  decision D1 applies to these records.
- Applies only to visitors whose choices were never copied to a user. Records under a legal hold, or tied to an open
  grievance or breach, are kept.
- Removes the visitor's consent records and principal entry. Audit ledger entries stay, as they cannot be
  changed. A returning visitor is asked again.
- Changing the setting is audited. A daily job applies it.

### Token safety

Visitor and user tokens set the `typ` claim (`WIDGET_VISITOR`, `WIDGET_USER`), so that
`JWTUtil.isTokenValid` and `getPrincipalClaims` reject them. Tests must prove a widget token is refused on
`admin` and `client` paths, including after a restart (untyped tokens have a legacy acceptance rule). The
`sync_token` that `record_consent` returns today is never passed to the widget.

## 7. APIs

### Widget API: `POST /api/v1/widget/{app_id}`

Accepted only if the App is active, its widget is activated and the request origin is one of its web
addresses.

| `_func` | Does | Needs |
|---|---|---|
| `get_config` | Branding, behaviour settings, and the active version and content of the policy for the visitor or signed-in user, limited to the linked purposes; closed purposes; current choices when a token is sent | Allowed origin |
| `record_consent` | Records choices for the linked purposes; the first anonymous call creates the visitor | Allowed origin; token after the first call |
| `get_consent` | Current choices for the linked purposes only | Visitor or user token |
| `transfer_visitor` | Copies the visitor's choices to the signed-in user and cancels the visitor token | Both tokens |

Nothing else is accepted.

- The request carries `choices: [{purpose_id, granted}]`, `policy_version`, `language`, `action` and a
  `request_id`.
- The server sets fiduciary, App, policy, user ID, capture mechanism, address, user agent and purpose names.
- A purpose switched from on to off goes through the **same path as `withdraw_consent`**, with its notices,
  retention timers and purge requests. Other changes go through the `record_consent` path. Both happen in one
  database transaction, which needs `withdrawConsent` refactored to share a connection.
- The withdrawal path records the visitor's language; today it writes `en`.
- `request_id` makes a retried call safe: a repeat returns the first result.
- A stale `policy_version` gets `409` for grants. A withdrawal is accepted whatever the version, so that a
  queued "off" is never lost.
- `get_config` lists the purposes that need an answer, so the widget does not compare versions itself.
- Anonymous visitors get no principal notifications.

### Client API

- `issue_widget_token`: new, WRITE scope. Needs an activated widget with a signed-in link.
- `transfer_visitor_consent { anonymous_user_id, user_id }`: new, WRITE scope, for Apps with their own
  interface. The server applies the rules of section 6.
- Changed behaviour for linked Apps: section 5.

### Admin API

| Functions | Permission | Roles |
|---|---|---|
| `app.create_app`, `app.update_app` (now with type and web addresses) | `apps:manage` | Admin |
| API key functions | `apikeys:manage` | Admin, as today |
| `app.get_app_link` | `apps:read` | As today |
| `policy.list_personas` | `policies:read` | As today |
| `policy.add_persona`, `policy.remove_persona` | `policies:write` | As today |
| `app.set_app_link`, `app.remove_app_link` | `apps:link` (new) | Admin, DPO |
| `widget.get_widget` | `widget:read` (new) | Admin, DPO, Operator, Auditor |
| `widget.save_widget`, `activate_widget`, `deactivate_widget`, `get_snippet` | `widget:write` (new) | Admin, DPO |

A DPO is limited to their own fiduciary.

### Request handling

- `InterceptingFilter` needs an explicit `widget` branch **before** the general `OPTIONS` handling. Without
  it, an unknown first path segment is treated as an admin service.
- CORS for this path only: echo the request origin if it is one of the App's web addresses, send
  `Vary: Origin`, allow the `Content-Type` and `X-Widget-Token` headers, send no credentials. Other paths are
  unchanged.
- Request bodies are capped at 32 KB and validated against a schema per function.

## 8. Purposes, Legal Basis and Children

### Legal basis

`legal_basis` is free text and is translated in each language, so it cannot drive behaviour. Add a
language-neutral field to each purpose:

```json
"legal_basis_type": "consent" | "legitimate_use" | "legal_obligation"
```

- Missing means `consent`, so existing policies behave as today.
- Publishing refuses a value that differs between languages.
- Non-consent purposes appear as information: no toggle, nothing recorded, and the server refuses a choice for
  them from the widget and from linked Apps. Scripts tagged with them run.
- `validate_consent` returns not granted for them, so applications must not gate such processing on it. A
  register of legitimate-use processing remains a separate roadmap item (parked: section 21).
- Consent purposes marked mandatory stay "always on", as today.
- The sample policies and the policy authoring help are updated.

### Children

The widget cannot verify age or a guardian.

- Activating a widget requires the DPO to declare that the website is not directed at children. This is
  audited.
- The widget API refuses `is_minor` and guardian fields.
- For a signed-in user stored as a minor, `record_consent` and `transfer_visitor` are refused and the widget shows
  a message pointing to the fiduciary's guardian process. Withdrawal is still accepted.
- An anonymous visitor cannot be known to be a child. The integration guide states this limit.

Apps using their own interface keep today's guardian flow.

## 9. Languages

**The widget supports every language defined in the linked policy**, whatever the language. There is no fixed
list, and adding a language to the policy needs no code change. A language switcher is shown.

- Notice and purpose text come from the policy, which already enforces the same purposes in every language.
- Interface labels are the policy's existing `buttons` (accept all, essential only, settings, save) and a new
  `widget_labels` object per language: close, details, legal basis, data used, shared with, retention, always
  on, for information, privacy notice link, language, save pending message, guardian message.
- Whoever translates and approves the policy therefore does the labels too. For a policy that is already
  published, the DPO can fill missing labels in the widget settings, without publishing a new version.
- **A widget cannot be activated while any policy language lacks a label.** The CMS does not
  machine-translate. English labels are built in.
- If a later policy version adds a language without labels, that language shows English labels and the console
  warns the DPO.
- Initial language: `data-lang`, then `<html lang>`, then the browser language, then `en`, then the first one.
- Right-to-left layout for `ur`, `ks` and `sd`. Language is recorded with each consent.

## 10. The Widget

`web/widget/v1/consent.js`, started from the reference banner. No dependencies and no build step. Breaking
changes get `v2`.

| Area | Behaviour |
|---|---|
| UI | Shadow DOM; banner, preference centre, language switcher; keyboard accessible with focus kept in the dialog |
| Styles | Constructable style sheets, so a site's CSP does not need `unsafe-inline` for styles |
| Choice | Accept and reject buttons styled identically; non-mandatory purposes off by default |
| Script gating | `<script type="text/plain" data-consent-category="...">`, as today |
| Withdrawal | Settings link always available. Stops gated scripts by reload and clears the cookies and storage keys listed per purpose in the widget settings. `HttpOnly` and third-party-domain cookies cannot be cleared; the console says so |
| Saving | A "yes" takes effect only once the CMS has recorded it. An "off" applies in the browser at once, even if the CMS is unreachable. A save that fails is queued in `localStorage` and retried with back-off and on the next page; the visitor is told it is pending |
| New policy version | `409` on a stale save, or a new version in `get_config`: the notice reloads and asks as in section 3 |
| Failure | If the CMS cannot be reached, a saved copy confirmed within the last 24 hours is used; otherwise optional scripts stay blocked (section 6). The website keeps working |
| Public API | `open`, `getPreferences`, `hasConsent`, `onChange`, `renderNotice`, `identify`, `reset` |

Websites with a Content Security Policy must allow the CMS in `script-src` and `connect-src`. The generated
instructions say so.

**Branding:** logo (`https` URL), accent colour (hex only), banner position, privacy page link. Stored on the
server and validated there; rendered as text, never as HTML.
The banner and the preference centre also show "Powered by" with the deployment's brand (`BRAND_NAME`), which the
DPO cannot change. The words are in English in every language.

## 11. Console Screens

| Screen | Change |
|---|---|
| Admin: Apps | App type; web addresses for websites. API keys stay on their own Admin page |
| DPO: App Purposes (new page, `web/console/dpo/apps.html`) | List of Apps with type, linked policy and widget status; link policy and purposes. The DPO cannot create Apps |
| DPO: Widget setup (opened from a website App) | See below |
| DPO: Settings | **Persona list**: add and remove personas, showing which policy uses each |
| DPO: Dashboard | Anonymous website visitors shown separately from Data Principals |
| DPO: Compliance (purge requests) | Bulk close by App and purpose, with a note, for Apps with no backend |
| DPO: Policies | Valid personas shown; refuses an unlisted persona or a second active policy for one; lists existing overlaps; "ask everyone again" at submission; the policy file gains `legal_basis_type` and `widget_labels`; flags new purposes not yet decided for linked Apps |

Widget setup, one page in sections:

| Section | Content |
|---|---|
| Sign-in | Which links the widget serves: visitor, signed-in, or both. Matching purposes shown with both descriptions |
| Appearance | Logo, accent colour, banner position, privacy page link |
| Languages | Each policy language, with missing interface labels to fill in |
| Cookies | Cookies and storage keys to clear per purpose |
| Retention | Days of inactivity after which anonymous visitor records are deleted |
| Preview | The banner and preference centre in each language, before activation |
| Activate | Not-for-children declaration, activate, deactivate |
| Embed code | Script tag and instructions for the web team |

Activation needs a website App with at least one web address and the purpose links it serves.

**Preview** uses the same `consent.js` with unsaved settings, in a sandboxed frame inside the console. It
records no consent and runs no website scripts. It shows desktop and mobile widths.

## 12. Security

| Threat | Control | What remains |
|---|---|---|
| Public App ID used to read or change other people's consent | Tokens required; no user ID accepted from the browser | A stolen token exposes that one visitor or user for its lifetime |
| Script on the website steals tokens | User tokens last 30 minutes | Cross-site scripting on the website defeats browser-held tokens |
| Another website uses the App ID | Web address list | Non-browser clients can forge `Origin` |
| Flood of fake consents | Limits per App and per address, daily cap on new visitors, deactivation | A patient attacker can still create some false records |
| App ID used against other APIs | The widget path accepts only its fixed function list; the App ID is never accepted as a credential elsewhere | - |
| A leaked API key records unrelated purposes | Linked Apps are limited to their purposes | Reads are not limited in the first release |
| Fake records pass as strong evidence | Capture mechanism `WIDGET_ANONYMOUS` or `WIDGET_AUTHENTICATED`, with App and origin | Anonymous widget evidence is weak |
| Branding used to inject script | Server-side validation; text rendering | - |

Rate limits reuse `LoginRateLimiter`, which needs eviction of old buckets before it takes keys from public
traffic. It stays in memory and per instance. `TRUSTED_PROXY` must be correct behind a proxy.

## 13. Data Model

One script per step, so each release carries only what it uses. Numbers assume this order of release. Every
script must be safe to re-run. The `db/` scripts run automatically only when a database is first created, so
upgrade steps must say to apply them.

| Script | Table or change | Content |
|---|---|---|
| `db/29_personas.sql` | `personas` (new) | Fiduciary, persona ID, added by and at. Seeded with the defaults and every persona used in existing policies |
| `db/30_retention_dates.sql` | `data_point_consents` (data only) | Fill `changed_at` and `collected_at` on each user's current consent record |
| | `retention_reviews` (new) | Fiduciary, user, purpose, due date, status, confirmed by and at |
| `db/31_app_purposes.sql` | `apps` | Add `app_type` (default `other`) |
| | `app_origins` (new) | App, web address |
| | `app_policy_links` (new) | App, audience (`visitor` or `signed_in`), policy ID, the purposes the policy held when saved (to flag later ones), linked by and at. Apps that are not websites use one row |
| | `app_purposes` (new) | App, audience, purpose ID; on signed-in rows, the paired visitor purpose ID |
| | `consent_records` | Add `app_id` |
| | `roles` | Add `apps:link` to built-in roles (also in `RolePermissions`) |
| `db/32_ask_again.sql` | `consent_policies` | Add `ask_everyone_again` (default false), `ask_again_reason` and `went_live_at` |
| `db/33_widget.sql` | `widget_settings` (new) | App (one row each), status, audiences served, branding, labels, cleanup list, anonymous retention days, not-for-children declaration |
| | `widget_requests` (new) | App, `request_id`, visitor, request hash, status and result; kept 24 hours, for safe retries |
| | `consent_records` | Add `origin` and `source_record_id` (the visitor record copied from) |
| | `data_principal` | Add `principal_type` (`ACCOUNT` default, or `ANONYMOUS`), `visitor_closed_at` (set when choices are copied; its token is then refused) and `last_seen_at` |
| | `roles` | Add `widget:read` and `widget:write` |
| `db/34_visitor_transfer.sql` | `data_principal` | Add `transferred_to_user_id`: on a visitor, the user its choices were copied to |

The mark for a purpose switched off individually is a field inside `data_point_consents`. Any new column that
holds a principal ID is added to `ErasureTargets`.

## 14. Implementation Plan

Nine steps in two releases. Each step starts with its tests, ends with `mvn clean test` passing with a
database, and records its cases in `tests/regression-test-cases.md`.

| Step | Delivers | Release | Depends on |
|---|---|---|---|
| 1 | Persona list and one active policy per persona | 0.6.x | - |
| 2 | Fixes to existing consent behaviour (section 19) | 0.6.x | - |
| 3 | App types, web addresses, purpose links, client API enforcement | 0.7 | 1 |
| 4 | Policy additions: legal basis type, widget labels, ask again | 0.7 | 1 |
| 5 | Widget server: settings, public API, tokens, limits | 0.7 | 3, 4; step 2 item 11 |
| 6 | Hosted widget and example website | 0.7 | 5 |
| 7 | Signed-in users and copying visitor choices | 0.7 | 2, 6 |
| 8 | Console: widget setup, preview, retention, dashboard | 0.7 | 7 |
| 9 | Documents, upgrade rehearsal, security review, release | 0.7 | All |

Step 3 is useful on its own: Apps with their own interface get purpose-level control before the widget exists.

### Step 1: Personas (0.6.x)

**Built on 5 December 2026**, with `PersonaRulesTest` and `PersonaDbTest`. Differences from the list below: a
fiduciary with no persona list gets the defaults on first use, so no change to fiduciary creation was needed.

Build:
1. `db/29_personas.sql`, with seeding. New fiduciaries get the defaults in code.
2. `util/PersonaRules.java`: read personas from the `en` block (else the first), check them against the list,
   find overlaps with active policies.
3. `Policy`: `list_personas` (`policies:read`), `add_persona` and `remove_persona` (`policies:write`),
   registered in `AccessMap`; changes audited.
4. `Policy`: warn when a draft is saved with an unlisted persona. On `publish_policy`, refuse an unlisted
   persona, a policy with no persona, and a new overlap.
5. `Ropa.activatePolicyIfComplete`: repeat the overlap check before activating.
6. `Consent` `link_user`: refuse when the two IDs hold consent under different policies.
7. Console: persona list in `dpo/settings.html`; valid values, warnings and existing overlaps in
   `dpo/policies.html`.
8. Sample policies, integration guides (one ID per persona), upgrade steps for `db/29` and release notes.

Tests: `PersonaRulesTest`; database tests for refusal at submission and activation, a new version of an
already overlapping policy, seeding twice, and `link_user` across policies.

Done when: an unlisted persona and a new overlap cannot go live, and existing active policies are unaffected.

### Step 2: Existing consent behaviour (0.6.x)

Independent of the widget.

**Built on 5 December 2026.** All four items reproduced in tests before the fix. No evidence signature covers
`data_point_consents` (certificates sign the audit trail). Differences from the list below: `db/30` records when
it ran (`retention_baseline`), and the retention job lists any purpose already due by then, rather than the
script computing due dates; the script does not rewrite `consent_expiry`, but the retention job brings a
later stored expiry back to the due date once a purpose has lapsed (for those listed, after the DPO confirms); the wallet's grant now merges like
`record_consent`.

1. For each of items 9 to 12, write a test that reproduces it. Drop any that does not reproduce.
2. Item 11: lock per principal around read, merge and write. The widget depends on this.
3. Item 12: remove the dependency on an `en` block.
4. Items 9 and 10: `collected_at` and `changed_at` per purpose, as in section 19.
5. `db/30_retention_dates.sql`: before writing it, check whether any evidence signature or integrity check
   covers `data_point_consents`. Then fill the dates and create `retention_reviews`.
6. `CESService`: use each purpose's own date and the RoPA entry matching its policy and purpose; pick up
   overdue purposes with no purge request; hold those found by the backfill until the DPO confirms.
7. The overdue report and confirmation in `Compliance` and `dpo/compliance.html`, and upgrade steps for
   `db/30`.

Done when: the reproducing tests pass and the conditions in section 19 are met.

### Step 3: Apps and purpose links

**Built on 5 December 2026**, with `AppPurposesTest`, `OriginRulesTest` and `AppLinksDbTest`. Section 18
question 1 was decided first: the DPO pairs visitor and signed-in purposes in the link. Differences from the
list below: `record_parent_consent` records only a guardian verification, with no policy or purpose, so there
is nothing to limit; `link_user` is also refused when the App is linked and the visitor's policy is not one of
its own; `apps:link` is a permission of its own, held by the DPO (and the Admin); one bulk close handles up to
500 requests; the `website-consent` example is linked through the console, as described in its README.

Build:
1. `db/31_app_purposes.sql`.
2. `App`: type and web addresses in `create_app` and `update_app` (Admin only); `util/OriginRules.java`.
3. `App`: `get_app_link`, `set_app_link`, `remove_app_link`; add `apps:link` to `AccessMap` and
   `RolePermissions`. Check that policy and purposes belong to the caller's fiduciary, and the persona rules
   for the two audiences. Audit every change.
4. `util/AppPurposes.java`: one place that loads an App's link, filters a policy in every language and
   decides whether a purpose is allowed.
5. `Policy`: filter `get_policy`, `get_active_policy` (with `audience` and `purpose_ids`) and
   `list_active_policies` for client calls from a linked App.
6. `Consent`: enforce the link on `record_consent` and `record_parent_consent`; store `app_id`; refuse an ID
   holding consent under another active policy, here and in `Wallet`.
7. `ces/CESService`: send purge requests to linked Apps as well as those found through `validate_consent`,
   without duplicates. `Compliance`: bulk close by App and purpose with a note, with its permission in
   `AccessMap` and the control in `dpo/compliance.html`.
8. Console: type and addresses in `admin/apps.html`; new `dpo/apps.html` with the warning before linking an
   integrated App, and flags for new purposes.
9. Link the `website-consent` example to a subset of purposes; update the system integration guide.

Tests: `AppPurposesTest`, `OriginRulesTest`; database tests for linked and unlinked Apps, reused IDs (other policy active and
archived), tenant limits and purge routing and bulk close (holds left out, each audited).

Done when: a linked App receives and records only its purposes through the client API, and an unlinked App
behaves as before.

### Step 4: Policy additions

**Built on 5 December 2026**, with `LegalBasisTest`, `WidgetLabelsTest`, `ReconsentRulesTest` and
`PolicyAdditionsDbTest`. Differences from the list below:

- Section 18 question 3 is answered: `get_active_consent` returns what needs an answer.
- It has its own script, `db/32_ask_again.sql`, so the widget script is `db/33`. `went_live_at` is recorded at
  activation, because an archived version may never have been live.
- A version that asks everyone again and is overtaken before going live passes the flag to the version that
  does go live.
- There is no separate policy schema file to change: `legal_basis_type` and `widget_labels` are checked by
  `Policy` when a version is validated and submitted.
- The RoPA draft takes its legal basis from `legal_basis_type` where given.
- "Contractual Necessity" purposes in the samples were given no type, so they remain consent: the three
  values have none for a contract.
- The reference banner shows non-consent purposes as information.
- The wallet looked policies up with an empty version, so it could not offer first-time consent; fixed.
- `validate_consent` still returns granted for a changed purpose that has not been answered again: asking is
  the application's, or the widget's, part.

Build:
1. `Policy` validation and the policy schema: `legal_basis_type` (section 8) and `widget_labels` (section 9).
2. `util/WidgetLabels.java`: built-in English labels and the completeness check.
3. `publish_policy`: accept "ask everyone again" and its reason; keep them with the version; audit.
4. `util/ReconsentRules.java`: given the version of a user's record and the active version, list the linked
   purposes that need an answer (section 3).
5. `validate_consent` and `Wallet`: treat non-consent purposes as in section 8.
6. `dpo/policies.html`: the choice at submission; policy authoring help and sample policies.

Tests: unit tests for labels, legal basis and re-consent; database test that the choice survives activation.

Done when: existing policies publish and behave as before, and the new fields are validated.

### Step 5: Widget server

**Built on 5 December 2026**, with `WidgetRulesTest`, `WidgetFrameworkTest`, `WidgetDbTest` and
`tests/widget-api-refusals.sh`. Differences from the list below:

- Every reason for not serving a request (unknown App, not a website, inactive, not activated, unlisted address)
  gets the same `403`, without CORS headers.
- A save that holds both a withdrawal and something refused (a stale notice, a closed or unlinked purpose, a grant
  by a stored child) applies the withdrawal and answers with the refusal's status, `success: false` and
  `withdrawn`. So a queued "off" is not lost inside a refused save.
- If the App is linked to another policy after a visitor was created, its token gets `401` and the browser starts
  again; an "off" sent with the token is still applied to the old record.
- `request_id` is 16 to 64 characters and kept for 24 hours; the same ID with a different body is `409`. The token
  is not stored: a repeat issues a new one for the same visitor.
- A save that changes nothing writes no record. Giving a lapsed "yes" again is recorded.
- Limits are held in memory per server instance and restart with it. Defaults: 1200 requests a minute per App, 60
  per address, 20 new visitors per address per hour and 10 000 per App per day
  (`WIDGET_APP_PER_MINUTE`, `WIDGET_ADDRESS_PER_MINUTE`, `WIDGET_ADDRESS_NEW_VISITORS_PER_HOUR`,
  `WIDGET_DAILY_NEW_VISITORS`). Behind a proxy, `TRUSTED_PROXY` must be set or all visitors share one address.
- The visitor token lasts 365 days and is renewed by `get_config` and by each save.
- `get_config` fills English labels where neither the policy nor the DPO gives one. This matters when a later
  version adds a language: the widget stays active and `get_widget` lists what is missing.
- `save_widget` refuses a change that would newly break an active widget.
- `get_snippet` builds the address from the console it is called from.
- Saving the anonymous retention setting works; deletion came with step 8. `source_record_id` is unused until
  step 7. Dashboard principal counts included anonymous visitors until step 8.
- `switched_off_individually` is kept by the widget only. The client API drops it from `record_consent`; accepting
  it from Apps with their own interface moves to step 7, where it is first read.
- History reads and the consent export carry the capture mechanism and web address.

Build:
1. `db/33_widget.sql`; `widget:read` and `widget:write` permissions.
2. `service/v1/Widget.java`, registered as `/api/v1/widget` for the admin path: `get_widget`, `save_widget`,
   `activate_widget`, `deactivate_widget`, `get_snippet`, with the activation checks of section 11.
3. `InterceptingFilter`: a branch for the public path `/api/v1/widget/{app_id}`, before the general `OPTIONS`
   handling and before the registry lookup, which shares the name `widget` with the admin path. It overrides
   the global CORS headers and dispatches to `service/v1/WidgetPublic.java`.
4. Request schemas, the 32 KB cap, and limits per App and address. Add eviction to `LoginRateLimiter` first.
5. `JWTUtil`: visitor token with `typ` `WIDGET_VISITOR`; refused by existing admin and principal checks.
6. Refactor `Consent.withdrawConsent` to run on a caller's connection and to record the language.
7. `get_config`, `record_consent`, `get_consent`: anonymous visitor creation, purpose and legal basis
   checks, withdrawal path, individual-off mark, `request_id`, stale version, capture mechanism, `origin`,
   children rules, no notifications to anonymous visitors.
8. Add new principal ID columns to `ErasureTargets`; label the new capture mechanisms in history and exports.

Tests: database tests for withdrawal results equal to `withdraw_consent`, safe retries and concurrent saves;
`tests/widget-api-refusals.sh` against a running instance, covering section 16.

Done when: every refusal passes and a visitor can record and read consent with `curl` and an allowed origin.

### Step 6: Hosted widget

**Built on 5 December 2026**, with `tests/widget-browser-walkthrough.mjs` (headless Chrome against a running
instance and the example site). Differences from the list below, and limits found:

- `identify`, `reset`, `data-signed-in` and the guardian message come with step 7.
- A new filter on `/widget/*` lets the browser keep the script for an hour and use that copy for a further day while
  refetching (`stale-while-revalidate`), so that the 24-hour rule can work during an outage. If the CMS is
  unreachable and the browser has no usable copy, the widget does not start and no gated script runs, including
  purposes that need no consent.
- A browser cannot read a refusal that has no CORS headers, so a deactivated widget or a removed address looks like
  an outage: a saved copy confirmed within 24 hours is still used.
- The scripts of non-consent purposes run once the notice is known. A mandatory consent purpose needs a recorded
  "yes" like any other, but that "yes" does not expire after 24 hours without the CMS.
- Purposes that need an answer are shown off. Leaving off something the CMS still holds as "yes" is sent as a
  separate save that does not mark it as switched off individually.
- A refused "yes" (old notice) puts the question again, even if no linked purpose changed.
- Closed purposes are not shown. The widget shows its own settings button only on pages with no `data-dpdp-open`
  element.
- The rest of the notice (security, processors, transfers, rights, grievance) is shown without headings, as there
  are no interface labels for them.
- Tried in Chrome only. Not tried: Firefox, Safari, phones, screen readers. Mandatory consent purposes and closed
  purposes are not in the browser walk-through.

Build:
1. `web/widget/v1/consent.js` from the reference banner: banner, preference centre, languages, right-to-left,
   keyboard use, Shadow DOM.
2. Script gating, current choices before scripts run, the 24-hour rule, the retry queue, "yes" only once
   recorded, cleanup of listed cookies, re-consent.
3. Check that the file is served with a JavaScript content type and loads cross-origin under the filter's
   default headers.
4. `examples/integration/website-widget/` (section 15).

Tests: the browser walk-through for anonymous visitors, in each policy language, with keyboard only and with a
Content Security Policy.

Done when: static pages on another origin collect, change and read consent with only the script tag.

### Step 7: Signed-in users

**Built on 5 December 2026**, with `TransferRulesTest`, database tests in `WidgetDbTest`, and sign-in steps in the
browser walk-through and the refusal script. How it works where the design did not say, or differs:

- `transfer_visitor` takes the user token in `X-Widget-Token` and the visitor token in the body (`visitor_token`).
- `db/34` records which user a visitor was copied to. A closed visitor can be copied again only to that user,
  which applies the table again and normally changes nothing, so a lost answer is safe to retry.
- The user's answer to a purpose is the latest in **all** their records under the signed-in policy, so a "no" from
  before a full withdrawal is not overwritten by a visitor "yes".
- A visitor "yes" that has lapsed, or is for a closed purpose, is not copied. "Switched off more recently" is
  judged against when the user's "yes" was first given; with either time unknown, nothing is withdrawn.
- A signed-in page needs no second set of tags. A script tagged with a visitor purpose follows the **paired**
  signed-in purpose; one tagged with a visitor purpose that does not rest on consent runs; one tagged with an
  unpaired visitor consent purpose stays blocked.
- A signed-in user's banner names the unanswered purposes, and its buttons answer only those.
- On a `data-signed-in` page nothing gated runs until `identify`. After about 2 seconds without it, only purposes
  not based on consent run; mandatory consent purposes wait too.
- Every page rendered for a signed-in user must call `identify`. A page that does not is treated as a visitor's.
- The user token is held in memory only. When the CMS refuses it, the document gets `dpdp:identify`.
- `reset` forgets the user and the visitor, clears the listed cookies and reloads if a script had run.
- For a child, `transfer_visitor` is refused and `record_consent` accepts only withdrawals. The widget then drops
  its visitor token, so those visitor choices are not copied later.
- It also drops the visitor token if the copy is refused because the user's ID holds consent under another policy.
- `transfer_visitor_consent`: the anonymous ID must hold consent under the App's visitor policy (`404`).
- `switched_off_individually` from client `record_consent` is kept while the purpose stays off.
- Tried in Chrome only. Not tried: a token expiring on an open page, two tabs signing in and out at once, and a
  real website's sign-in.

Build:
1. `issue_widget_token` and `transfer_visitor_consent`: add to the client function list with the WRITE scope.
2. `JWTUtil`: user token with `typ` `WIDGET_USER`, 30 minutes.
3. `util/TransferRules.java`: the copy table of section 6, used by both routes; accept
   `switched_off_individually` in client `record_consent`.
4. `transfer_visitor`: one transaction that writes the user's record, applies withdrawals and closes the
   visitor.
5. Widget: `identify`, `reset`, `data-signed-in`, the guardian message.
6. Mock sign-in in the example.

Tests: `TransferRulesTest` for every row; database tests for repeat calls, a closed visitor's token and a
minor.

Done when: sign-in on the example copies choices with no prompt and asks only unanswered purposes.

### Step 8: Console and retention

Build:
1. `dpo/widget.html`: the sections in section 11, preview and embed code; navigation.
2. Retention job in `JobManager`, applying the setting daily, with holds and exclusions (section 6).
3. `AdminDash` and the DPO dashboard: anonymous visitors counted separately.

Tests: database tests for retention; a browser check for each role; preview records nothing.

Done when: an Admin and a DPO can take a new website from App creation to a working snippet without calling an
API by hand.

**Built** (5 December 2026). No database script. Differences and additions:

- The page is `web/console/dpo/widget.html`, opened from **Apps -> Manage** (see the 9 December change at the top; it was first opened from **App Purposes**, which shows each
  widget's status). Settings are saved together; links and pairs are still edited on App Purposes and shown here.
- Preview: a new function, `preview_widget` (`widget:read`), returns what a browser would be given for unsaved
  settings. The page shows it with `consent.js` in `data-preview` mode, in a sandboxed frame with no origin. In that
  mode the script makes no call to the CMS and keeps nothing; on a page that has an origin the tag does nothing.
- The preview does not show the signed-in banner's behaviour of asking only unanswered purposes: it shows all.
- Retention (`util/VisitorRetention`, daily): activity is the later of the visitor's last visit or save and any
  record. Kept besides the cases in section 6: a visitor with an open rights request, and one whose record a
  grievance names, even a closed one. A visitor also recorded by another App is kept. Rows that only name the
  visitor (validations, notifications, retention reviews, recent saves) are deleted too; purge requests stay.
  One audit entry per App and run gives the count, with no visitor IDs. At most 50 000 per App per run.
- The period applies whether or not the widget is active. The console warns before a period is set or shortened.
- "Open breach" means a breach not marked `RESOLVED`.
- The DPO dashboard shows anonymous visitors under the Data Principals count. The Principals screen and the
  principal export still list them.
- The Admin has all permissions and can therefore open widget settings too.
- On **Admin -> Apps**, **Edit** raised a script error and left the name and fiduciary unlocked; fixed.

Not verified: browsers other than Chrome; the console page on a phone; the daily run against a large number of
visitors (step 9 load test).

### Step 9: Release

1. Upgrade steps for `db/33` and `db/34` in the production deployment guide (`db/29` and `db/30` ship with
   steps 1 and 2), and
   release notes including what existing integrations will notice.
2. Integration guides: both routes, Content Security Policy, current-choice checks for own interfaces, limits.
3. Rehearse an upgrade of an existing database; test on a real `https` domain.
4. Load test with anonymous volume, including the consent expiry job.
5. Independent security review of the public path and the changed client API; close findings.
6. Counsel answers on section 18.

## 15. Testing

### Example websites

- The existing `website-consent` example shows the **own interface** route: its App is linked to a subset of
  purposes, and it shows and records only those.
- Add `examples/integration/website-widget/` for the widget:

| File | Purpose |
|---|---|
| `index.html`, `privacy.html` | Static pages with only the widget script tag, gated test scripts and a "Cookie settings" link |
| `server.py` | Serves the pages. For the signed-in flow only, a mock sign-in that calls `issue_widget_token` with the App key |
| `README.md` | Setup and the walk-through below |

It comes with a visitor policy and a customer policy whose matching purposes the DPO pairs in the link. Mock sign-in follows the existing
example: on only when listening on localhost.

### Local testing

The CMS runs on `http://localhost:8080` and the example on `http://localhost:3555` (set `PORT` if taken). A
different port is a different origin, so every call is cross-origin, as on a real website.

1. The Admin creates the App with the web address `http://localhost:3555`.
2. The DPO links its purposes and activates the widget.
3. Opening the example as `http://127.0.0.1:3555` is a different origin and must be refused.

### Browser walk-through

1. Admin creates the App with its address and key; DPO links both policies and activates the widget.
2. First visit: banner shows, gated scripts do not run.
3. Accept, reload, change one purpose off: records, notices and purge requests appear in the console.
4. Stop the CMS, switch one purpose off and another on: the "off" applies at once, the "on" runs no script.
   Start it again: both changes arrive, and the script for the "on" runs.
5. Sign in: visitor choices appear on the user's record with no prompt, and only unanswered purposes are
   asked.
6. Switch a purpose off for that user through the client API: the next page load does not run its script.
7. With the CMS stopped, a saved copy older than 24 hours runs no optional script.
8. Sign out, choose "Essential only", sign in: the user's "yes" remains. Switch one purpose off individually
   as a visitor, sign in: it is withdrawn.
9. Publish a new version that changes a linked purpose: the banner asks again. Publish one with "ask everyone
   again": every returning visitor is asked.
10. Open the page from an address that is not listed, then deactivate the widget: both are refused.

## 16. Done When

- A linked App using its own interface receives and records only its purposes; an unlinked App is unchanged.
- Only the Admin can create an App, set its web addresses or manage its keys.
- A static page on a listed address collects, changes and reads consent with only the script tag.
- A site with a backend identifies a signed-in user with one `issue_widget_token` call.
- Tests show refusal of: a wrong origin, a deactivated widget or App, a function off the list, a tampered or
  expired token, a token from another App, a closed visitor's token, a widget token on `client` or `admin`
  paths, a choice for a non-consent purpose, a grant by a stored minor, a purpose not linked to the App,
  `link_user` across policies, and requests over the limit.
- At sign-in, visitor choices are copied as in section 6, and the copied record can be told apart.
- A choice turned off elsewhere stops the script at the next page load of an identified user, and the 24-hour
  rule holds.
- No script runs for a "yes" the CMS has not recorded.
- A policy naming an unlisted persona, or a second active policy for a persona, cannot be published.
- Widget records are distinguishable in consent history and exports.
- Every language of the linked policy displays fully.
- The widget works under a stated Content Security Policy and is keyboard accessible.
- A security review of the new public surface and the changed client API is completed.

## 17. Later

More policies per App, more branding, usage per App, sign-in inside the widget, GTM template, cookie scanning
and purpose mapping, multi-instance rate limits, DNS proof of ownership for web addresses, restricting reads
to an App's purposes.

## 18. Open Questions

Questions 1 and 3 are decided. For the others the plan assumes the default until answered.

| # | Question | Default assumed | Needed by |
|---|---|---|---|
| 1 | **Shared purpose IDs are refused today.** `publish_policy` rejects a purpose ID already used by another active or submitted policy of the fiduciary (`Policy.publishPolicyInDb`), but copying at sign-in (section 6) and the RoPA lookup (section 19) assume the visitor and signed-in policies share IDs. Map matching purposes in the App link, or relax the rule between those two policies? | **Decided 5 December 2026:** the DPO pairs purposes in the App link; the rule stays | Done in step 3 |
| 2 | Counsel: does a "yes" after withdrawal start a new period, and does the period run from when consent was recorded where collection continues? | Yes to both. An unchanged "yes" does not restart it, and there is no "renew consent" action | Step 2 |
| 3 | How does an App with its own interface learn that a new version needs fresh consent? | **Decided 5 December 2026:** the CMS tells it, in `get_active_consent`, by the widget's rules | Done in step 4 |
| 4 | Counsel: minimum retention for anonymous visitor records | 365 days | Step 8 |
| 5 | Counsel: is a "yes" copied from the visitor notice valid consent under the signed-in policy? | Yes | Step 7 |
| 6 | Should anonymous compliance events be grouped, to limit volume? | Not grouped | Step 5 |

## 19. Existing Behaviour to Fix

Found by reading the code on `release/0.6.2`. **Nothing has been reproduced in a running system.** All four are
to be fixed in 0.6.x, each confirmed by a test first. Item numbers continue from the review in section 20.

| # | Severity | Behaviour | Where | Proposed action |
|---|---|---|---|---|
| 9 | High | A RoPA retention period counted from collection runs from the latest consent record, so each save restarts it; one RoPA entry's period is applied across the fiduciary | `ExpiryDates.effective`, `CESService.getRopaRetention` | Collection date per purpose, below |
| 10 | High | Withdrawing one purpose renews the expiry of other purposes | `Consent.withdrawConsent` (`keepGroup`), `CESUtil.appendConsentExpiry` | Collection date per purpose, below |
| 11 | Medium | Concurrent saves can lose a change or fail: the prior record is read outside the write transaction | `Consent` `record_consent`, `getActiveConsentFromDb` | Lock per principal around read, merge and write |
| 12 | Medium | Recording consent expects an `en` block in the policy | `CESUtil.appendConsentExpiry` | Remove the dependency |

### Collection date per purpose (items 9 and 10)

This changes existing behaviour and is independent of the widget.

#### Problem

A marketing consent given in January 2026 with one year's retention from collection should fall due in January
2027. If only analytics is changed in November 2026:

- With an active RoPA retention period counted from collection, the purge job counts from the **latest
  record**, so marketing moves to November 2027.
- Withdrawing a purpose also rewrites the saved expiry of other purposes counted from collection.
- The saved expiry alone is not enough: a screen that sends all its purposes on each save gives an unchanged
  "yes" a fresh expiry.

#### Collection date

Each entry in `data_point_consents` gets two dates, both set by the server. No new table.

- `changed_at`: when the answer for that purpose last changed. The copy rules in section 6 compare this, not
  the caller's `timestamp_updated`.
- `collected_at`: when the current "yes" was first given, as follows.

| Event for that purpose | `collected_at` |
|---|---|
| First "yes" | Now |
| "Yes" saved again, unchanged | Kept |
| Another purpose changes | Kept |
| Withdrawn | Kept |
| "Yes" again after withdrawal | New date (**counsel to confirm**) |
| Never granted | None, so nothing falls due |
| "Yes" copied from a visitor at sign-in | The visitor's date is kept |

#### Due date

| Retention counted from | Due date |
|---|---|
| Collection | `collected_at` + retention period |
| Cessation | Withdrawal date + retention period |
| Erasure request | Immediate, as today |

The period is the RoPA entry's for **that purpose in that policy** (`ropa_entries.source_purpose_id` and
`linked_policy_ids`), falling back to the policy's. Matching the policy keeps one entry's period away from
other purposes. Today one entry's period is applied to every purpose of the fiduciary.

#### Code changes

| Area | Change |
|---|---|
| `ConsentMerge`, `Consent.record_consent` | Set or keep `collected_at`; do not renew the expiry of an unchanged "yes" |
| `Consent.withdrawConsent` | Change only the withdrawn purposes |
| `CESUtil.appendConsentExpiry` | Calculate from `collected_at` |
| `ExpiryDates.effective`, `CESService` | Use the purpose's own date and the RoPA period for its policy and purpose, for both reminder and purge |
| `Wallet` | Apply the same rules to its consent changes |

#### Existing records

- Fill `changed_at` and `collected_at` from history. For `collected_at`: the first "yes" in the current
  unbroken run. For a withdrawn purpose, the run that ended with the withdrawal. The script must be safe to
  re-run.
- The dates are written **only to each user's current record**, which is the one the CES reads. History is left
  as captured. The run is recorded in the audit log.
- Corrected dates may already be past. Today the job acts only on dates falling between its last run and now,
  so **these would be missed**. It must also pick up overdue purposes that have no purge request.
- That can raise many purge requests at once. Produce a report first, held in `retention_reviews`; the DPO
  confirms before they are raised.

#### Done when

Tests show: the November example stays due in January 2027; a repeated "yes" does not move the date;
withdrawing one purpose leaves others unchanged; each purpose uses its own RoPA period; overdue records are
reported and, once confirmed, raise one purge request each.

#### Assumed until counsel answers

A "yes" after withdrawal starts a new period; an unchanged "yes" does not, and there is no "renew consent"
action; the period runs from when consent was recorded. The DPO confirms before overdue purges are raised.

## 20. Review Record

A self-review on 4 December found these gaps in the earlier design. Gaps 1 to 7 were decided by 5 December; 8 is recorded as a limitation.

| # | Gap | Outcome |
|---|---|---|
| 1 | Shared computer: A's "yes" could be recorded as B's | Accepted risk |
| 2 | A "no" given elsewhere did not stop website scripts | Current choices fetched first; 24-hour rule (section 6) |
| 3 | The visitor token survived sign-in and sign-out | Closed after copying, cleared at sign-out (section 6) |
| 4 | Purge requests did not reach website tags | Sent to linked Apps, closed in bulk where there is no backend (section 5); grouping is section 18, question 6 |
| 5 | A "yes" could run scripts with no central record | Applies only once recorded (section 10) |
| 6 | Free-text personas could bypass the one-policy rule | Persona list checked by the server (section 3) |
| 7 | A notice change outside linked purposes did not ask again | "Ask everyone again" (section 3) |
| 8 | Each host treats the visitor as new | Stated limitation (section 6) |

Items 9 to 12 concern existing code and are in section 19.

Remaining limits: a non-browser client can forge an allowed origin and create false anonymous records, and the
daily cap that limits this can also block real visitors; high anonymous volume adds load to the consent expiry
job.

## 21. Parked: Legitimate Use Support

**Parked on 5 December 2026.** Legitimate use must be supported. The gaps below were found after step 4, by
reading the code; **none has been reproduced in a running system**. The approach is proposed, not agreed.

### Root cause

The CMS knows that a person's data is used for a purpose only from an entry in `data_point_consents`. A purpose
not based on consent takes no choice, so for linked Apps and the wallet no entry exists.
`ConsentPurposes.problems` also refuses an empty record, so a person with only such processing cannot be
registered at all.

### Gaps (a purpose with no entry)

| # | Severity | Feature | What happens | Where |
|---|---|---|---|---|
| L1 | Root | Recording | A linked App and the wallet are refused a choice; an empty record is refused | `Consent` `record_consent`, `Wallet`, `ConsentPurposes` |
| L2 | High | Retention | No `collected_at`, so nothing falls due: no reminder, no purge | `CESService.dueDates`, `RetentionDue` |
| L3 | High | Erasure request | Purges are raised only for entries, so none reaches any App, linked or not. By API key, a person with no record gets `404` | `CESService.handleErasure`, `Consent` `erasure_request` |
| L4 | High | May I process? | `validate_consent` says only "not granted": not that processing is allowed, nor that the purpose is closed or objected to. It logs no validation, so the App gains no purge routing from it | `Consent.validateConsent` |
| L5 | High | Breach notices | Affected people are found by a granted consent | `Breach.resolveAffectedPrincipalsByPurpose` |
| L6 | High | Access summary | The purpose and its RoPA entry are missing unless an App once validated it | `Rights.buildDataMap` |
| L7 | Medium | Legal holds | Cannot be placed on a person never registered | `Compliance` (requires `data_principal`) |
| L8 | Medium | Closing a purpose | Counts and ends only granted consent, so shows nobody affected | `Purpose` |
| L9 | Medium | RoPA report | Lists nobody against the activity | `JobManager` `ROPA_REPORT` |
| L10 | Medium | End of processing | No way to say employment or a service ended, so retention counted from cessation cannot start | No function |
| L11 | Medium | Which legitimate use | The clause of section 7 is not captured | Policy JSON, RoPA |

### Inconsistencies

| # | Behaviour | Where |
|---|---|---|
| L12 | **Missed in step 4:** the rights portal shows a switch for these purposes, saves it as consent and offers it for withdrawal | `web/rights/dashboard.html` |
| L13 | An unlinked App can still record a "yes" or "no", so retention and purges depend on how the App is set up | `Consent` `record_consent` |
| L14 | Withdrawal and erasure treat such an old entry as consent withdrawn; `withdraw_consent` accepts the purpose by name | `Consent.deny` |
| L15 | A purpose changed back to consent: a "yes" recorded while it was legitimate use passes `validate_consent`, though `reconsent` lists it as changed | `Consent.validateConsent` |

`web/tour/consent-manager.js`, `voice-based-consent.html` and `parent-consent.html` also call `record_consent`
and have not been checked.

### Legal points to confirm with counsel

- Under section 7(a), data the person volunteered, they can object, and the access, correction and erasure
  rights (sections 11 and 12) apply. Other clauses, such as employment or a medical emergency, differ. This
  rests on secondary commentary; the Act's text was not read in this check.
- The design has no way to record an objection.
- Whether the samples' "Contractual Necessity" purposes, which have no type and so remain consent, should be
  legitimate use.

### Proposed approach

Keep legitimate use separate from consent, not stored as a "yes".

1. Policy: the section 7 clause on each legitimate-use purpose.
2. A processing register: person, purpose, start, end, objection (7(a) only), policy version, App. It covers
   `legal_obligation` too, where erasure differs because a law may require the data to be kept.
3. Functions to record, end and object, and a check that answers "allowed, and on what basis".
   `validate_consent` keeps meaning consent only.
4. Connect the register to retention, erasure, purge routing, breach, access summary, holds, purpose closing and
   reports. Add its principal column to `ErasureTargets`.
5. Screens: information in the rights portal, with "Object" for 7(a).

### Open when resumed

| Question | Recommendation |
|---|---|
| How does the CMS learn that a person falls under a purpose? | The App tells it; the policy alone gives no reliable start date |
| When? | Soon. It was recommended before step 5; the work was parked instead |
| The rights portal (L12) | Fix first: it is small and does not depend on the register |
