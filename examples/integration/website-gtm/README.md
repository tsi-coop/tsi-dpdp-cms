# Example: Google Tag Manager behind the consent widget

A pretend website whose analytics and advertising tags are loaded by Google Tag Manager (GTM). The CMS's hosted widget
asks the visitor, and its Google adapter tells Google Consent Mode what was chosen, so tags wait for consent.
The page shows, live, what Google has been told and what the tags have done.

```bash
CMS_URL=http://localhost:8080 APP_ID=<website App id> GTM_ID=GTM-XXXXXXX python3 server.py   # GTM_ID optional
# open http://localhost:3555  (the address you gave the App)
```

Set up first, in the DPO console: **Apps -> Manage -> Set up widget**, then the **Google tags** step (map each purpose to
Google's consent types) and activate. In your Tag Manager container, give each tag its consent settings and a Custom Event
trigger for `dpdp_consent_update`. The full steps are in the
[System Integration Guide](../../../docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode).

This is the "edit the page" route: the page carries the adapter and widget lines before the GTM snippet (see `index.html`).
A site that imports the Tag Manager template instead keeps its pages unchanged. The template route needs an `https` CMS
address, so it cannot be tried against `http://localhost`.
