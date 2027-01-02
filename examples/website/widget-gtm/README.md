# Example: Google Tag Manager behind the consent widget

A pretend website whose analytics and ad tags are loaded by Google Tag Manager (GTM). The CMS's hosted widget asks the visitor. Its Google adapter tells Google Consent Mode what was chosen, so the tags wait for consent. The page shows, live, what Google has been told and what the tags have done.

```bash
CMS_URL=http://localhost:8080 APP_ID=<website App id> GTM_ID=GTM-XXXXXXX python3 server.py   # GTM_ID optional
# open http://localhost:3555  (the address you gave the App)
```

Set up first:

1. In the DPO console, go to Apps -> Manage -> Set up widget. In the Google tags step, map each purpose to Google's consent types. Then activate.
2. In your Tag Manager container, give each tag its consent settings and a Custom Event trigger for `dpdp_consent_update`.

The full steps are in the [Website Guide](../../../docs/guides/website-consent-banner-integration-guide.md#google-tag-manager-and-google-consent-mode).

This example uses the "edit the page" route. The page has the adapter and widget lines before the GTM snippet (see `index.html`). A site that imports the Tag Manager template instead leaves its pages unchanged. The template route needs an `https` CMS address, so you cannot try it against `http://localhost`.
