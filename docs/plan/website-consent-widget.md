# Design Note: Website Consent Widget and Public Site Key

Status: draft for discussion. Target: 0.7. Requested by partners. Nothing described as new here is built.

## 1. Goal

A DPO generates one `<script>` tag. A web team pastes it into a website and gets a branded consent banner and
preference centre backed by the CMS, **without building a backend proxy**.

Today the [reference banner](../../examples/integration/website-consent) needs each site to host the script
and run a proxy that holds the App API key and secret
([integration guide](../guides/website-consent-banner-integration-guide.md)).

**Not in scope for the first release:** signed-in principals, consent for children, rights requests and
grievances from the widget, cookie scanning, GTM template, mobile SDKs.

## 2. The Problem With a Key in a Web Page

Anyone can copy a key out of a page and call the API with any tool. A site key therefore **identifies a
website; it does not authenticate a person**. The design assumes the key is public and limits what it can do.

| Threat | Control | What remains |
|---|---|---|
| Key used to read or change other people's consent | Visitor token (section 4); no lookup by user ID alone | A stolen visitor token exposes that one anonymous visitor |
| Another website embeds the key | Origin allow-list per site | Non-browser clients can forge `Origin` |
| Script floods the CMS with fake consents | Rate limits per key and per address; quotas; revocation | A patient attacker can still create some false records |
| Key used against other APIs | Separate key type, separate path, fixed function list | - |
| Fake records pass as strong evidence | Records marked as captured by the widget | Widget evidence is weaker than authenticated capture |
| Branding settings used to inject script | Server-side validation; text rendered as text | - |

## 3. Site Key

A new key type in its own table, **not** a row in `api_keys`, so that no existing path can accept it by
mistake.

| Attribute | Rule |
|---|---|
| Format | `pk_` followed by at least 128 random bits. No secret |
| Binding | One fiduciary, one App, one policy |
| Origins | Exact list of `https://host[:port]`. No wildcards in the first release. `localhost` only outside production |
| Domain approval | Admin approves each origin; it should fall under the fiduciary's DNS-verified domain, with a recorded reason otherwise |
| Status | Active or revoked; revocation takes effect on the next request |
| Audit | Create, change of origins or policy, and revoke are audited |

### API

A new path category, `/api/v1/widget/{site_key}`, separate from `client`, `public` and `admin`. The key is in
the URL so that the CMS can answer a CORS preflight for the right site.

| Function | Does | Needs |
|---|---|---|
| `get_config` | Branding, banner text settings, and the active policy notice and version of the bound policy; closed purposes marked | Site key, allowed origin |
| `record_consent` | Records choices for the bound policy. The first call creates the visitor | Site key, allowed origin; visitor token after the first call |
| `get_consent` | Returns this visitor's current choices | Visitor token |

Nothing else is accepted: no `validate_consent`, `link_user`, history, erasure, grievances or purge calls.
Withdrawal is `record_consent` with the purpose set to false; whether that must also run the effects of
`withdraw_consent` (notices, purge requests) is an open question (section 10).

The server sets the fiduciary, app, policy, capture mechanism, address and user agent. It ignores any value
for these sent by the browser, and refuses `is_minor` and guardian fields.

### CORS

CORS headers today come from the single `ALLOWED_ORIGINS` environment setting. The widget path must instead
echo the request origin only if it is on that site key's list, send `Vary: Origin`, and send no credentials.
Behaviour of the other paths does not change.

## 4. Visitor Identity

The reference banner lets the browser choose its `anon_` ID. Without a proxy that is not enough.

- On the first `record_consent` the **server** creates the ID (`anon_` + random) and returns it with a
  signed visitor token bound to that ID and site key.
- The token is stored in the site's `localStorage` and is required to read or change that visitor's consent.
- A request naming a user ID without a matching token is refused.
- Losing the token (cleared storage) means a new visitor; the old record stays until retention removes it.
- The token proves "same browser", not identity. It is never valid for any other API.

**Sign-in (later phase):** the website's backend, using its normal secret API key, calls `link_user` after it
has authenticated the person. The browser cannot link accounts by itself.

## 5. Hosted Widget

- Served by the CMS at a versioned path, for example `/widget/v1/consent.js`. Breaking changes get `v2`.
- Starts from the reference banner: Shadow DOM, preference centre, script gating, `window.DPDPConsent`.
- Fails closed: if the CMS cannot be reached, gated scripts stay blocked and the website keeps working.
- Withdrawal is reachable at any time through a settings link, as easily as consent was given.
- Asks again when the active policy version differs from the one the visitor answered.

```html
<script src="https://cms.example.com/widget/v1/consent.js"
        data-site-key="pk_..." defer></script>
```

Websites with a Content Security Policy must allow the CMS in `script-src` and `connect-src`. The generated
instructions should say so.

## 6. Who Does What

| Step | Role | Console |
|---|---|---|
| Create the website App, approve origins, issue and revoke the site key | Admin | Admin: Apps and API Keys |
| Choose the policy, set branding, preview, copy the embed code | DPO (own fiduciary) | DPO: new **Website Consent** page |
| View settings | Auditor | Read-only |

New permissions are needed for managing site keys (Admin) and configuring the widget (DPO).

**Branding, phase 1:** logo (`https` URL), accent colour (hex only), banner position, button labels per
language, privacy page link. Settings live on the server, so a change needs no edit to the website. Notice and
purpose text always come from the published policy, never from branding settings. Accept and reject must be
equally prominent; this is not configurable.

## 7. Data and Operations

- **Schema:** a new migration (`db/29_...`) for site keys, their origins and widget settings. The `db/` scripts
  run only when a database is first created, so the upgrade steps must say to apply it.
- **Evidence:** a new `capture_mechanism` value for the widget, plus site key ID and origin.
- **Rate limits:** the existing limiter is in memory and per instance. Limits are needed per site key and per
  client address (`TRUSTED_PROXY` must be set correctly behind a proxy). Multi-instance limits are not
  covered.
- **Volume:** anonymous visitors can far outnumber account holders. They need their own retention period, and
  the dashboard's Data Principals count should show them separately.
- **Erasure:** any new column holding a principal ID must be added to `ErasureTargets`.
- **Availability:** every page view of a customer website may reach the CMS. `get_config` should be cacheable
  for a short time.

## 8. Phases

| Phase | Content |
|---|---|
| 1 (partner minimum) | Site key, widget API, visitor token, rate limits, hosted widget, basic branding, snippet generation |
| 2 | Live preview, more branding, usage view per site, key rotation |
| 3 | Sign-in linking guide and support, GTM template, cookie scanning and purpose mapping |

## 9. Done When (Phase 1)

- A static page on another origin collects, changes and reads consent with only the script tag.
- Tests show refusal of: a wrong origin, a revoked key, a function off the list, another visitor's ID, a
  tampered token, a site key on `client` or `admin` paths, and requests over the rate limit.
- Widget records are distinguishable in consent history and exports.
- The widget works under a stated Content Security Policy and is keyboard accessible.
- A security review of the new unauthenticated surface is completed before release.

## 10. Open Questions

1. Is the partners' need anonymous cookie consent only, or signed-in users as well?
2. Will one installation serve many client websites? If so, should a DPO create site keys within
   Admin-approved domains?
3. Should switching a purpose off in the widget have the full effects of `withdraw_consent`?
4. How long are anonymous visitor records kept? (Needs counsel, and relates to the retention decision D1.)
5. How should a purpose with a legal basis other than consent appear in the banner?
6. What should the widget do about children, given that it cannot verify age or a guardian?
7. Is a hosted multi-language label set needed in phase 1, and for which languages?
