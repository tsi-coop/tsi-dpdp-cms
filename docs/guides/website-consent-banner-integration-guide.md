# Website Guide

Document version: 2.0
Audience: web developers who add a DPDP cookie and consent banner to a public website.

Two ways to do it. Pick one. You can change later, or run both.

| Choose | When |
|---|---|
| [Route 1: the hosted widget](#route-1-the-hosted-widget) | Anonymous visitors. A standard look is fine. One script tag, no backend, no API key. |
| [Route 2: your own banner](#route-2-your-own-banner) | You need your own design or flow, signed-in users in the same banner, or choices that pass through your backend. |

---

## Route 1: the hosted widget

Before you start, the DPO must:

1. have published a policy for the persona `online_visitor`;
2. have set up and activated the widget for your website App ([set-up steps](#setting-it-up-and-the-api-behind-it)).

For a website App, the CMS hosts the consent banner and the preference centre. For anonymous visitors, the website adds a script tag. It needs no API key and no backend. For [signed-in users](#signed-in-users), the website's backend makes one call.

```html
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>

<!-- held back until the purpose may run -->
<script type="text/plain" data-consent-category="purpose_analytics" src="analytics.js"></script>

<!-- opens the preference centre; without such an element the widget shows its own button -->
<a href="#" data-dpdp-open>Cookie settings</a>
```

`data-lang` sets the first language. Without it, the widget uses the page's `<html lang>`, then the browser's. `window.DPDPConsent` offers `open()`, `getPreferences()`, `hasConsent(id)`, `onChange(fn)` and `renderNotice(element)`. The event `dpdp:consent` fires when what may run changes. The script loads with `defer`, so use these from deferred scripts or after `DOMContentLoaded`. A working site is in [`examples/website/widget`](../../examples/website/widget/).

How it behaves:

- A "yes" runs a script only after the CMS has recorded it. An "off" applies at once. If the script had already run, the page reloads. The widget also clears the cookies and storage keys listed for that purpose in the widget settings. It cannot clear `HttpOnly` cookies or cookies of other domains. Saves that did not go through are tried again.
- The widget fetches the current choices before gated scripts run. If the CMS does not answer in about 2 seconds, it uses a copy the CMS confirmed in the last 24 hours. Without one, optional scripts stay blocked. Purposes not based on consent still run.
- The browser keeps the widget script for an hour. It may use that copy for one more day while it fetches a new one. If the CMS cannot be reached and the browser has no usable copy, the widget does not start and no gated script runs.
- The widget and the website's own banner (its API key) are switched on and off separately. In DPO console -> Apps -> Manage, the website's first screen offers both routes. Each has its own set-up steps and its own Deactivate. To move to your own banner, activate the own-banner route, then deactivate the widget. To move back, do the reverse.
- To a browser that already holds a choice, deactivating the widget or removing a web address looks like an outage. It can keep using its copy for up to 24 hours.
- Content Security Policy: allow the CMS in `script-src` and `connect-src`. If you set a logo, add its host to `img-src`. No `unsafe-inline` is needed. A `nonce` on a held-back script is carried over.

### Setting it up, and the API behind it

The widget shows the whole live policy of the persona `online_visitor`. To keep a purpose off the banner, leave it out of that policy. There is one such policy per organisation, and it names no other persona. A website App is not linked to purposes.

Set-up:

1. The administrator makes the App a website and adds its web addresses.
2. The DPO publishes the `online_visitor` policy.
3. The DPO opens Apps, chooses Manage on the App's row, then Set up widget under Hosted widget.
4. The DPO follows the steps: notice; website details (the look, and the cookies to clear; a questionnaire collects these from the web team); languages; retention; preview; activate. Activating includes declaring that the site is not aimed at children.
5. The DPO copies the script tag.

The widget cannot be activated without that policy. Every language of the policy needs the widget's button and label texts, from the policy or the setup page.

The same can be done through `/api/v1/admin/widget`: `get_widget`, `save_widget`, `preview_widget`, `activate_widget` (`"not_directed_at_children": true`), `deactivate_widget` and `get_snippet`.

Anonymous visitor retention is off unless the DPO sets a period, of at least 365 days. Then, each day, visitors with no save or visit for that long are deleted with their consent records. A returning browser is asked again. If you keep visitor IDs elsewhere, expect them to stop working.

The browser calls `POST /api/v1/widget/<app_id>` with `Content-Type: application/json`, from a listed address:

| `_func` | Request | Answer |
|---|---|---|
| `get_config` | `language` (optional); header `X-Widget-Token` if held | `policy`, `branding`, `cleanup`; with a token, `visitor`: choices, `needs_answer`, a renewed token |
| `record_consent` | `choices: [{"purpose_id","granted"}]`, `policy_version`, `action` (`accept_all`, `essential_only`, `preferences`), `request_id` (new for each save, 16-64 characters), `language`; header `X-Widget-Token` after the first save | `choices`, `withdrawn`, `visitor_token` |
| `get_consent` | header `X-Widget-Token` | `choices`, `policy_version`, `needs_answer` |

```bash
curl -X POST https://cms.example.com/api/v1/widget/<app_id> -H 'Origin: https://www.example.com' -H 'Content-Type: application/json' \
  -d '{"_func":"record_consent","choices":[{"purpose_id":"purpose_newsletter","granted":true}],"policy_version":"1.0","language":"en","action":"preferences","request_id":"a-new-random-value-0001"}'
```

- The server creates the visitor on the first save. Keep `visitor_token`. If it is lost, the browser becomes a new visitor.
- Only consent purposes take a choice. Switching a "yes" off is a withdrawal. It is accepted even on an old `policy_version`. Other changes on an old version get `409`.
- If a save mixes a withdrawal with something refused, the withdrawal still applies. The answer carries the refusal's status, `success: false` and `withdrawn`.
- `401`: drop the token and start again. `403`: not allowed for this address, purpose or function. `429`: slow down.
- The origin check stops other websites from using a visitor's browser. It cannot stop a script outside a browser from claiming a listed origin. So treat anonymous records as weak evidence.

### Signed-in users

The widget serves visitors only. Collect signed-in users' consent in your registration and account pages, under the policy for their persona (customer, patient and so on). Use the [client API](system-integration-guide.md#5-consent-collection) or an App linked to that policy. Visitor choices are not copied to the account.

### Google Tag Manager and Google Consent Mode

Many sites load analytics and ad tags through Google Tag Manager (GTM). The widget can tell Google tags what each visitor chose, using Google Consent Mode. Those tags then wait for consent, and stop when it is withdrawn. It is optional and switched on per website. A site that does not use it sees no change.

The DPO, in the CMS console only. Under Apps -> Manage -> Set up widget, go to the Google tags step.

- Tick that the website uses Google tags.
- For each purpose, tick the Google consent types it controls: `analytics_storage`, `ad_storage`, `ad_user_data`, `ad_personalization`, `functionality_storage`, `personalization_storage`, `security_storage`. Or tick "No Google signal". Nothing is ticked for you.
- A type is granted only when every purpose ticked for it is on. A type that no purpose controls stays denied. Security storage is granted unless you tick it.
- The table below the mapping shows what Google would be told for Accept all, Reject all and each purpose alone.
- The Embed code step then shows the instructions below.

The web person, route 1: the Tag Manager template. The website's pages do not change. The site must already have the standard Tag Manager snippet. In Tag Manager (tagmanager.google.com), on the site's container:

1. Go to Templates, New, and import the template the console offers (`/widget/v1/gtm/dpdp-consent-template.tpl` on your CMS).
2. Add a tag of that type with the CMS address and the App ID. The console shows both. Fire it on Consent Initialization - All Pages. It sets every type to denied, then loads the adapter and the widget.
3. For each existing tag, under Advanced Settings, Consent Settings, require the Google consent types it needs. Google's own tags already check theirs. Other tags need "Require additional consent for tag to fire".
4. Give each of those tags a Custom Event trigger for `dpdp_consent_update`, next to its other triggers. A tag that fires only on All Pages is tried once, while consent is still denied. It is not tried again by itself.
5. Submit and Publish the container. A saved but unpublished container has no tags. Then test in Preview mode, in a clean browser with ad blockers off. Google caches a published container for a few minutes.

The web person, route 2: edit the pages instead. Put the adapter before the widget and before the Tag Manager snippet. The console's Embed code step gives these lines with the App ID filled in:

```html
<script src="https://cms.example.com/widget/v1/adapters/google.js"></script>
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
<!-- the site's Google Tag Manager snippet -->
```

Do not use the template and these tags on the same page.

What reaches Google:

- At once: `consent default`, with every type `denied` (security storage `granted`) and `wait_for_update: 500`.
- When the widget knows the choices, and each time they change: `consent update` with the mapped types, and the `dataLayer` event `dpdp_consent_update` with `{dpdp_consent: {<purpose id>: true|false}}`.
- The widget's own rules still hold. A "yes" is sent only after the CMS has recorded it. An "off" applies at once. If the CMS cannot be reached and no choice confirmed in the last 24 hours is held, nothing is granted.

Limits:

- The CMS records what the visitor chose. The site's tags must respect it.
- This does not control a tag that ignores Consent Mode, or a non-Google tag without its own consent setting in Tag Manager.
- A script that has run cannot be undone. Google tags stop at the next event. A page reload removes the rest.
- Server-side Tag Manager receives the signals. What it does with them is for the organisation to enforce and log.
- The widget is not a Google-certified consent management platform.
- It does not detect children. The DPO declares, when activating, that the website is not aimed at them.
- The CMS does not scan for tags. Keep a list of every tag in the container and its consent setting. The web team questionnaire asks which tags the container holds.

---

## Route 2: your own banner

Your banner, behind your own backend. The DPO activates the App's own-banner route (Apps -> Manage -> Own banner). No widget setup is needed.

### What you get

A consent banner on your website, backed by TSI DPDP CMS:

- a banner with Accept all, Reject non-essential and Manage preferences;
- a preference centre, where each optional purpose can be switched on or off;
- a privacy notice page built from the same policy;
- script gating, so analytics and ad tags wait until the visitor agrees.

Every choice is saved in the CMS as a consent record you can audit. It is tied to the policy the visitor saw.

The guide has two parts:

- [Part 1: Try the demo](#part-1-try-the-demo). About 30 minutes. Run the ready-made example on your machine and see it all work.
- [Part 2: Add it to your own site](#part-2-add-it-to-your-own-site). The same pieces, in your stack.

Do the checkpoint at the end of each step before you move on.

> It does not scan cookies. Consent is per purpose in your policy, such as "Analytics" or "Marketing", not per cookie. You describe your cookies as purposes in the policy. Then you tag the scripts that serve each purpose.

#### How it fits together

```
Browser (consent-banner.js)  ──►  Your backend (proxy)  ──►  TSI DPDP CMS
   no credentials                 holds X-API-Key/Secret      /api/v1/client/policy
                                  whitelists requests         /api/v1/client/consent
```

Never put the API key and secret in page JavaScript. Anything in the browser is public, and the secret carries every permission the key has. Your backend calls the CMS. The browser only calls your two endpoints. The CMS also refuses `X-API-Secret` on browser requests from other sites.

The example is in [`examples/website/own-banner/`](../../examples/website/own-banner/).

---

### Part 1: Try the demo

#### Step 1: Have a running CMS

You need the CMS running, with an admin account. If you don't have that yet, follow the [Local Development Guide](local-development-guide.md), or the [README](../../README.md#installation) for the quick route. This guide assumes the CMS is at `http://localhost:8080`.

> Checkpoint: you can sign in to the console at <http://localhost:8080/console/>.

#### Step 2: Publish the sample website policy

The example comes with a policy for a typical company website, in English and Hindi.

| File | What it is |
|---|---|
| [`examples/policy/website/website_visitor_v1.json`](../../examples/policy/website/website_visitor_v1.json) | The policy to load in the DPO console. |
| [`examples/ropa/website/website_visitor_v1.txt`](../../examples/ropa/website/website_visitor_v1.txt) | The DPO's RoPA blueprint for the same policy. |

It has these purposes:

| Purpose id | Basis | Mandatory | Typical use |
|---|---|---|---|
| `purpose_site_essential` | Consent | yes | Essential cookies, logs, security |
| `purpose_contact_enquiry` | Consent | no | Contact or support form |
| `purpose_newsletter` | Consent | no | Newsletter |
| `purpose_analytics` | Consent | no | Analytics cookies |
| `purpose_marketing` | Consent | no | Ad pixels and cookies |

1. In the DPO console, open Policies and create a policy. Give it a Policy ID (for example `WEBSITE_VISITOR`), a Version (for example `1.0`) and a jurisdiction. Upload `website_visitor_v1.json`.
2. Publish it the usual way. The CMS drafts the RoPA from the policy. The DPO checks it against the `.txt` blueprint. Then you publish. Section 5 of the [Implementation Guide](implementation-guide.md) walks through this.

Write down the Policy ID. You need it in Step 4.

> Checkpoint: the policy shows as Active on the Policies page.

#### Step 3: Create an API key for the website

1. Sign in as an ADMIN. Use Apps -> Add New App to add the website. Then go to API Keys.
2. Create a key with the READ and WRITE scopes.
3. Copy the API Key and the API Secret now. The console shows them once only.

> Checkpoint: you have a key (a UUID) and a secret, saved somewhere safe.

#### Step 4: Start the demo server

The demo has a small server that holds the key and secret and serves the page. It needs only Python 3. There is nothing to install.

```bash
cd examples/website/own-banner
CMS_BASE_URL=http://localhost:8080 \
CMS_API_KEY=<your-key> CMS_API_SECRET=<your-secret> \
POLICY_ID=<your-policy-id> \
python3 proxy/server.py
```

Leave it running. You should see `Serving demo on http://127.0.0.1:8090`.

> Checkpoint: in a second terminal, `curl http://localhost:8090/consent-api/policy` prints your policy as JSON. If you get an error about the key or secret, check Step 3 again.

#### Step 5: Use the banner

1. Open <http://localhost:8090> in a private window, so no earlier choice is remembered.
2. The banner appears. Click Manage preferences, switch Analytics on, and save.
3. The demo page has a script tied to `purpose_analytics`. It runs only now, after you agreed.
4. Open Cookie settings (the link on the page), switch Analytics off, and save.
5. Open <http://localhost:8090/privacy.html>. This is the privacy notice, built live from the published policy.

> Checkpoint: the banner showed on the first visit and not after you chose. In the DPO console (Principals page), a visitor whose ID starts with `anon_` now has consent records for the purposes you switched.

#### Step 6 (optional): Try the sign-in flow

Accept cookies. The page shows the visitor's anonymous ID and a Sign in button. Sign in with any email in the popup. The ID changes to the account ID. The page lists the calls the server made:

- `record_consent` as the anonymous ID;
- `link_user` from the anonymous ID to the account;
- `record_consent` as the account.

This is how consent given before login moves to the account. See Part 2, Step 7.

The sign-in is fake. It only works while the server listens on `127.0.0.1`. Never turn it on (`DEMO_LOGIN`) in production.

> Checkpoint: after you sign in, the visitor's earlier consent records are linked to the account.

You have now seen the whole flow. Next, put it into your own site.

---

### Part 2: Add it to your own site

#### Step 1: Define your purposes and publish the policy

Start from the sample policy in Part 1. Replace the sample parts: the organisation name, the `sunrise-books.test` addresses, the DPO contact, processors, retention periods and safeguards. Remove the purposes you don't need, with their processors and data categories. Each purpose needs a fixed `id`, a `name`, a `description` and `is_mandatory_for_service`. Publish it as in Part 1, Step 2.

Three rules matter:

- The purpose IDs on your pages (Step 4) must match the published policy exactly.
- Use `purpose_site_essential` only for what is truly needed. The banner gives it no switch. Never put analytics or ads under it.
- Give each purpose a `legal_basis_type`: `consent`, `legitimate_use` or `legal_obligation`. It is required on every purpose of a new version. A purpose not based on consent also names its s.7 clause. Such a purpose is shown for information only. The banner records no choice for it and runs its tagged scripts. `validate_consent` never reports it as consented, so don't gate it on that call. The sample has none. "Website security and operation" is not an s.7 ground, so `purpose_site_essential` rests on consent and is mandatory. The banner shows it as always on, with no switch, and records it as granted, even on Reject all.

The notice must also say how to withdraw consent, with a link, how to complain to the Data Protection Board, and whom to contact. The policy carries these in `withdrawal_info`, `links.withdraw_consent_url`, `board_complaint_info` and `grievance_redressal_info`. The CMS will not send a version for review without them.

> These are sample templates, not legal advice. Your DPO or counsel must review the legal bases (in particular, mandatory consent for essential cookies), retention periods, processors and the Hindi text before use.

> Checkpoint: your policy is Active, and you have a list of the purpose IDs your scripts will use.

#### Step 2: Build two endpoints in your backend

Create an API key as in Part 1, Step 3. Then add exactly two endpoints on your own site. `examples/website/own-banner/proxy/server.py` does all of this in about 100 lines of plain Python. Port it to your stack.

Endpoint 1: `GET /consent-api/policy`

Call the CMS and return its answer unchanged:

```
POST {CMS}/api/v1/client/policy      (X-API-Key / X-API-Secret)
{ "_func": "get_policy", "policy_id": "<POLICY_ID>" }
```

Or use `get_active_policy` with `fiduciary_id` and `jurisdiction`, so the banner always shows the live policy. See the [System Integration Guide](system-integration-guide.md). You can cache the answer for a few minutes.

Endpoint 2: `POST /consent-api/consent`

Take the banner's JSON and pass on a checked `record_consent`:

```
POST {CMS}/api/v1/client/consent
{ "_func": "record_consent", "policy_id": "<POLICY_ID>", "user_id": "...",
  "language_selected": "en", "consent_mechanism": "...",
  "data_point_consents": [ { "data_point_id", "consent_granted",
                             "purpose_agreed_to", "timestamp_updated" } ] }
```

Your endpoint must:

- Fix `_func` and `policy_id` in your code. Never take them from the browser.
- Decide the user ID itself (Step 7). Use the logged-in account from your session if there is one. Otherwise accept the browser's ID only if it matches `^anon_[A-Za-z0-9_-]{8,64}$`, and refuse anything else. This stops anyone writing consent against someone else's account.
- Copy only known fields, check their types, and limit the body size. The example allows 32 KB.
- Send choices only for purposes based on consent. For an App linked to purposes, the CMS refuses a record that includes any other kind.
- The banner may send all purposes or only some. A call that names some purposes changes only those; the visitor's other choices stay. See "One purpose, or some purposes" in the [System Integration Guide](system-integration-guide.md#record-consent). Don't leave a purpose out to withdraw it. Send `consent_granted: false`.
- Rate-limit per IP address. This endpoint is public.

> The IP address. The CMS records the caller's address, which is your backend's, not the visitor's. The visitor's IP is not passed on. Don't rely on it in the evidence.

> Checkpoint: `curl` your policy endpoint and get the policy JSON. POST a consent with `"user_id": "someone@example.com"` and get a `400`. POST one with `"user_id": "anon_abcdefgh1234"` and get a `200`.

#### Step 3: Add the widget to your pages

Copy `consent-banner.js` to your static files and include it on every page:

```html
<script src="/assets/consent-banner.js" defer
        data-policy-url="/consent-api/policy"
        data-consent-url="/consent-api/consent"
        data-privacy-url="/privacy"></script>
```

| Attribute | Default | Meaning |
|---|---|---|
| `data-policy-url` | required | Your policy endpoint |
| `data-consent-url` | required | Your consent endpoint |
| `data-storage-key` | `dpdp_consent` | localStorage key prefix |
| `data-expiry-days` | `365` | Ask again after this many days |
| `data-position` | `bottom` | `bottom`, `bottom-left`, `bottom-right` |
| `data-color` | `#006A67` | Accent colour |
| `data-privacy-url` | none | Adds a "full privacy policy" link in the preference centre |

Good to know:

- The language follows `<html lang>`, then the browser's language, then `en`.
- The banner shows again when the policy version changes. So consent always matches the notice shown.
- The demo banner sends consent and does not wait for the answer. The visitor's choice applies in the browser at once. The CMS records consent against the live policy version. It answers `409` if the version the banner sent is no longer live, for example because the DPO published a new one while the page was open. The demo ignores that answer. So that one choice is not recorded in the CMS, and the visitor sees the new notice on their next page. A real integration should treat any non-OK answer as "fetch the policy again and ask again".
- If the policy cannot be loaded, the banner does not show and gated scripts stay blocked. The rest of the site still works.
- Mandatory purposes show as "Always on" and cannot be switched off.
- All policy text is escaped before it is shown.

> Checkpoint: open a page in a private window. The banner appears.

#### Step 4: Gate your third-party scripts

Change `type` to `text/plain` and add the purpose ID from your policy. The script runs only once that purpose is granted, or at page load if consent already exists:

```html
<script type="text/plain" data-consent-category="purpose_analytics"
        src="https://www.googletagmanager.com/gtag/js?id=G-XXXX"></script>
```

A script that has run cannot be undone. After a withdrawal, reload the page, or react to the change and stop the vendor's SDK yourself:

```js
DPDPConsent.onChange(function (prefs) {
  if (!prefs.purpose_analytics) { /* opt out of your analytics SDK, or reload */ }
});
// or: document.addEventListener('dpdp:consent', e => e.detail)
```

> Checkpoint: on a first visit, the Network tab shows no request to the analytics vendor. After you accept, it does.

> Using Google Tag Manager? With your own banner, you tell Google what was chosen. Set Consent Mode to `denied` before the container loads. After the CMS records the choice, send a `consent update` and a `dataLayer` event. The hosted widget does this for you. See [Google Tag Manager and Google Consent Mode](#google-tag-manager-and-google-consent-mode).

#### Step 5: Add a "Cookie settings" link (required)

Withdrawing consent must be as easy as giving it. Add a link that is always there, for example in the footer. Any element with `data-dpdp-open` opens the preference centre:

```html
<a href="#" data-dpdp-open>Cookie settings</a>
```

> Checkpoint: the link opens the preference centre with the saved choices.

#### Step 6: Add the privacy notice page

Build the full notice from the same published policy: purposes, legal basis, data used, recipients, retention. Then the page cannot drift from what visitors agree to:

```html
<div id="notice"></div>
<script src="/assets/consent-banner.js" defer data-policy-url="..." data-consent-url="..."></script>
<script>
  window.addEventListener('load', () => DPDPConsent.renderNotice(document.getElementById('notice')));
</script>
```

This notice is built from the policy's structure. It shows the rights summary, how to withdraw, how to complain to the Board, and the DPO's contact, from the policy's own texts. It does not cover everything your DPO may need, such as transfers abroad and children's data. Add that text around the container.

> Checkpoint: the page lists every purpose in your policy.

#### Step 7: Handle anonymous and logged-in visitors

The banner always sends a random `anon_<uuid>` ID, kept in the browser's localStorage. It is not truly anonymous. It is a lasting ID for that browser, so describe it as a cookie ID in your notice. The banner never sends an account ID. Your backend decides who the visitor is:

| Visitor | `user_id` recorded | How |
|---|---|---|
| Not logged in | the browser's `anon_...` ID | accepted only if it matches the `anon_` pattern |
| Logged in | the account ID from your session | the browser's value is ignored |

Linking at sign-in. Your login handler should pass on the browser's `anon_` ID, for example as a parameter to your login call. Your backend then calls `link_user` once per pair, from `anonymous_user_id` to `authenticated_user_id`. See the [System Integration Guide](system-integration-guide.md). Consent given before login then moves to the account. As a fallback, a consent request from a logged-in visitor that still carries an unlinked `anon_` ID makes the same link.

What to replace in the example. In `proxy/server.py`, replace the function `session_user(handler)` with a lookup in your real session store, or a checked signed cookie or JWT. It must return the account ID from something the browser cannot fake. The demo version reads an in-memory table filled by `/demo/login?user=<id>`, which only exists with the `DEMO_LOGIN` switch.

Use the same account ID your other systems use with the CMS, for example when they call `validate_consent`. Otherwise the history will not line up.

> Checkpoint: after login, new records use the account ID, and the earlier anonymous history is linked to it.

#### Step 8: Run the full test checklist

Before launch, check every item:

- [ ] First visit: the banner shows, and no gated script has run (Network tab).
- [ ] Accept all: gated scripts run, and a consent record appears in the CMS.
- [ ] Reject non-essential: only mandatory purposes are granted, and gated scripts stay blocked.
- [ ] Reload: no banner, and the earlier choice applies.
- [ ] "Cookie settings" opens the centre with the saved choices, and saving records new consent.
- [ ] Publish a new policy version: the banner shows again.
- [ ] Stop the CMS: the site still works, the banner is hidden, and gated scripts stay blocked.
- [ ] Keyboard only: Tab reaches every control, and Esc closes the preference centre.
- [ ] The page source and network traffic contain no API key or secret.
- [ ] A fake `user_id`, such as an email address, from a logged-out browser gets `400`.
- [ ] After login, new records use the account ID, and the earlier anonymous history is linked to it.

---

### Limitations

- It does not find cookies or list them one by one.
- Consent is kept per browser (localStorage). It does not follow the visitor to another device until they log in and you link the IDs.
- A withdrawal is recorded in the CMS, but it cannot stop scripts already running in the browser.
- Button labels come from the policy's optional `buttons` object (`accept_all`, `reject_all_non_essential`, `manage_preferences`). Otherwise they are in English. "Save my choices", "Close" and "Details" are always in English.

### Common problems

| Problem | Likely cause and fix |
|---|---|
| The banner never appears | The policy endpoint failed, so the banner stays hidden. Open `/consent-api/policy` in the browser and check the answer. |
| `401` from either endpoint | The key or secret in your backend is wrong, or the key lacks a scope (READ for the policy, WRITE for consent). A missing scope shows as `401`, not `403`. Create a new key with both READ and WRITE. |
| A gated script never runs | Its `data-consent-category` does not exactly match a purpose ID in the published policy. |
| `409` on consent | The policy version changed while the page was open. Fetch the policy again and ask again. |
| Consent saved but not linked after login | Your login handler is not passing the `anon_` ID to your backend. |
