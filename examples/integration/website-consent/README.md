# Website Consent Banner (standalone example)

A cookie and consent banner, preference centre and privacy notice for any website, backed by TSI DPDP CMS. No framework and no build step.

| File | Purpose |
|---|---|
| `consent-banner.js` | The banner. Shadow-DOM interface, script gating, public JS API. |
| `proxy/server.py` | A tiny proxy, in plain Python, that keeps the API key and secret on the server. In production, replace it with a few lines in your own backend. |
| `index.html` | Demo page with the banner, a gated script and a "Cookie settings" link. |
| `privacy.html` | Demo privacy notice page, built live from the published policy. |

For a site with no backend, see [`../website-widget`](../website-widget/). It uses the widget the CMS hosts, for anonymous visitors.

## Which purposes the banner shows

The banner shows every purpose of the policy it is given. To leave a purpose off the banner, leave it out of the policy. A website App cannot be linked to only some purposes.

- A purpose that does not rest on consent (`legal_basis_type`) is shown for information, and no choice is recorded for it.
- In the sample, `purpose_site_essential` is consent marked mandatory for the service. It shows as always on, and is recorded as granted.
- Every purpose you gate scripts on (`data-consent-category`) must be in the policy.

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

The demo's gated script is tied to `purpose_analytics`. That matches the sample policy `examples/policy/website/website_visitor_v1.json` (RoPA: `examples/ropa/website/website_visitor_v1.txt`). To use another policy, change `data-consent-category` in `index.html`.

### Try the sign-in flow

1. Accept cookies. The page shows the anonymous user ID and a Sign in button.
2. Sign in with any email in the popup. The ID changes to the account ID.
3. The page lists the `link_user` and `record_consent` calls the proxy made. The sign-in records the account under the same policy.

The sign-in is fake. It is on by default only because the proxy listens on `127.0.0.1`. If you set `HOST` to anything else, it turns off unless you set `DEMO_LOGIN=1`. Never turn it on in production. See Part 2, Step 7 of the guide.

The full details, security notes and production advice are in the [Website Consent Banner Integration Guide](../../../docs/guides/website-consent-banner-integration-guide.md).
