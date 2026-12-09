# Website Integration examples

| Folder | What it is |
|---|---|
| [`scripts/`](scripts/) | API reference clients: consent and grievance lifecycle test scripts, notification listener, purge handler. |
| [`website-consent/`](website-consent/) | Standalone website consent banner with a backend proxy. See the [Website Consent Banner Integration Guide](../../docs/guides/website-consent-banner-integration-guide.md). |
| [`website-widget/`](website-widget/) | Website using the consent widget hosted by the CMS: one script tag, no backend; optional mock sign-in. |
| [`website-gtm/`](website-gtm/) | The same widget with Google Tag Manager behind it: shows what Google Consent Mode is told and when the container's tags fire. See the [System Integration Guide](../../docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode). |

Small examples of other integration patterns get their own standalone folder here. Full product integrations (WordPress, Shopify and so on) are built by partners on the SDKs.
