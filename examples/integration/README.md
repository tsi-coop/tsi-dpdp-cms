# Website Integration examples

| Folder | What it is |
|---|---|
| [`scripts/`](scripts/) | Sample API clients: test scripts for the consent and grievance lifecycles, a notification listener and a purge handler. |
| [`guardian-consent/`](guardian-consent/) | A script for the consent of a lawful guardian of a person with a disability. It checks each answer. |
| [`website-consent/`](website-consent/) | A website's own consent banner, with a small backend. See the [Website Consent Banner Integration Guide](../../docs/guides/website-consent-banner-integration-guide.md). |
| [`website-widget/`](website-widget/) | A website using the widget the CMS hosts: one script tag, no backend. Optional fake sign-in. |
| [`website-gtm/`](website-gtm/) | The same widget with Google Tag Manager behind it. It shows what Google Consent Mode is told, and when the container's tags fire. See the [System Integration Guide](../../docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode). |

Small examples of other integration patterns get their own folder here. Full product integrations, such as WordPress or Shopify, are built by partners on the SDKs.
