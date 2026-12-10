# Website Consent Banner (standalone example)

A drop-in cookie / consent banner, preference center and privacy-notice renderer
for any website, backed by TSI DPDP CMS. No framework, no build step.

| File | Purpose |
|---|---|
| `consent-banner.js` | The widget. Shadow-DOM UI, script gating, public JS API. |
| `proxy/server.py` | Tiny stdlib proxy that holds the API key/secret server-side. Replace with a few lines in your own backend for production. |
| `index.html` | Demo page with the banner, a gated script and a "Cookie settings" link. |
| `privacy.html` | Demo of a privacy notice page rendered live from the published policy. |

## Limit the banner to some purposes

The banner shows and records whatever the CMS returns for its App. To give this website only part of a policy:

1. As the platform administrator, set the demo's App to type **website** (**Admin -> Apps**) and add its address, for example `http://localhost:8090` (accepted outside production only).
2. As DPO, open **App Purposes**, link the App's **visitor** policy (the sample `website_visitor_v1`), and tick only the purposes this site uses, for example `purpose_site_essential` and `purpose_analytics`.
3. Reload the demo: the banner and the privacy page list only those purposes, and the CMS refuses a record for any other.

A purpose that does not rest on consent (`legal_basis_type`) is shown for information and not recorded. In the sample, `purpose_site_essential` is consent marked mandatory for the service: it is shown as always on and recorded as granted.

Keep any purpose you gate scripts on (`data-consent-category`) among the ticked ones. The sign-in demo records the
account under the same policy. For a site with no backend, see [`../website-widget`](../website-widget/), which uses the
widget hosted by the CMS (anonymous visitors only so far).

## Run the demo

```bash
# Needs a published policy and an App API key with READ + WRITE scopes.
# The DPO must first activate the App's own banner (Apps -> Manage -> Own banner);
# until then the CMS answers 403 to this key.
CMS_BASE_URL=http://localhost:8080 \
CMS_API_KEY=<uuid> CMS_API_SECRET=<secret> \
POLICY_ID=<published policy id> \
python3 proxy/server.py
# open http://localhost:8090
```

To try the sign-in flow: accept cookies, and the page shows the anonymous user id with a
**Sign in** button. Sign in with any email in the popup and the id changes to the account id; the
page also lists the `link_user` and `record_consent` calls the proxy made. The sign-in is a fake
session and is on by default only because the proxy listens on `127.0.0.1`. If you set `HOST` to
anything else it turns off unless you set `DEMO_LOGIN=1`. Never enable it in production. See guide
section 10.

The demo's gated script is tied to `purpose_analytics`, which matches the sample policy
`examples/policy/website/website_visitor_v1.json` (RoPA: `examples/ropa/website/website_visitor_v1.txt`).
Use another policy by changing `data-consent-category` in `index.html`.

Full details, security notes and production guidance:
[Website Consent Banner Integration Guide](../../../docs/guides/website-consent-banner-integration-guide.md).
