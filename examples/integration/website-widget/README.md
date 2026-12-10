# Website with the hosted consent widget

Pages that collect consent with one script tag served by TSI DPDP CMS. No backend and no API key are needed for visitors. Your website handles signed-in users' consent in its account pages, not the widget.

| File | Purpose |
|---|---|
| `index.html` | The widget's embed code (paste yours here), three test scripts held back by purpose, and a "Cookie settings" link |
| `privacy.html` | The privacy notice, written into the page by the widget from the live policy |
| `server.py` | Optional. Serves the pages with a strict Content Security Policy and fills in the embed code |
| `page.js`, `gated/`, `site.css` | Demo only |

If your website already has a backend and its own design, see [`../website-consent`](../website-consent/).

## Set up

On a local instance (`http://localhost:8080`):

1. Administrator, in Admin -> Apps: create an App of type website with the web address `http://localhost:3555`. This address is accepted outside production only.
2. DPO: publish the sample policy `examples/policy/website/website_visitor_v1.json` (persona `online_visitor`). Open Apps, choose Manage on the App's row, and under Hosted widget choose Set up widget. The Notice step shows that policy and its purposes. The website uses all of it, so there is nothing to choose.
3. DPO: go through the steps.
   - In Website details, under Cookies to clear, list `demo_analytics` for Website Analytics and `demo_marketing` for Advertising & Marketing Measurement.
   - Look at the Preview.
   - On Activate, tick the declaration and click Activate.
4. Copy the embed code. Activating takes you back to Apps. Follow Get the embed code and click Copy.
5. Paste it over the `<script src="https://cms.example.com/...">` line in the `<head>` of `index.html` and `privacy.html`. Then serve the folder as static files:

```bash
python3 -m http.server 3555
# open http://localhost:3555
```

No environment variables, no build and no backend. If the page says "The widget is not set up yet", the embed code has not been pasted.

### Stricter variant: `server.py`

`server.py` serves the same pages with a strict Content Security Policy. Paste the embed code into `index.html` as above, then run it with no arguments. It reads the CMS address and App ID from that tag:

```bash
python3 server.py
# open http://localhost:3555
```

Or skip the pasting and set them instead. It fills them into every page: `CMS_URL=http://localhost:8080 APP_ID=<the App's id> python3 server.py`.

## Walk-through

1. First visit: the banner shows. The essential script runs, because its purpose does not rest on consent. The others are blocked.
2. Accept: the other two run once the CMS has recorded the choice.
3. Open Cookie settings and switch marketing off. The page reloads, the script stays off, and its cookie is cleared. The record, and any purge request, appear in the console.
4. Stop the CMS. Switch one purpose off and another on. The "off" applies at once; the "on" runs nothing. Start the CMS again and reload: both choices arrive.
5. Publish a new version that changes a purpose: the banner asks again.
6. Open `http://127.0.0.1:3555`. It is a different address, so there is no widget and nothing runs.

[`tests/widget-browser-walkthrough.mjs`](../../../tests/widget-browser-walkthrough.mjs) runs these steps in headless Chrome.

## On your own site

```html
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
<script type="text/plain" data-consent-category="<purpose id>" src="your-tag.js"></script>
<a href="#" data-dpdp-open>Cookie settings</a>
```

The details are in the [System Integration Guide](../../../docs/guides/system-integration-guide.md).
