# Website with the hosted consent widget

Pages that collect consent with one script tag served by TSI DPDP CMS. Visitors need no backend and no API key.
Consent from signed-in users is handled by your website and its account pages, not by the widget.

| File | Purpose |
|---|---|
| `index.html` | The widget's embed code (paste yours here), three test scripts held back by purpose, and a "Cookie settings" link |
| `privacy.html` | The privacy notice, written into the page by the widget from the live policy |
| `server.py` | Optional: serves the pages with a strict Content Security Policy and fills in the embed code |
| `page.js`, `gated/`, `site.css` | Demo only |

For a website that already has a backend and its own interface, see [`../website-consent`](../website-consent/).

## Set up

On a local instance (`http://localhost:8080`):

1. **Administrator, Admin -> Apps:** create an App of type **website** with the web address `http://localhost:3555`
   (accepted outside production only).
2. **DPO:** publish the sample policy `examples/policy/website/website_visitor_v1.json` (persona `online_visitor`), then open
   **Apps**, choose **Manage** on the App's row, and under **Hosted widget** choose **Set up widget**. The **Notice** step shows that policy and its purposes: the
   website uses it in full, so there is nothing to choose.
3. **DPO, activate the widget:** continue through the steps. In **Website details**, under **Cookies to clear**, list `demo_analytics` for Website Analytics
   and `demo_marketing` for Advertising & Marketing Measurement, look at the **Preview**, and on **Activate** tick the
   declaration and **Activate**.
4. **Copy the embed code:** activating returns you to **Apps**; follow **Get the embed code** and click **Copy**.
5. **Paste it** over the `<script src="https://cms.example.com/...">` line in the `<head>` of `index.html` and
   `privacy.html`, then serve the folder as static files:

```bash
python3 -m http.server 3555
# open http://localhost:3555
```

No environment variables, no build and no backend. If the page shows "The widget is not set up yet", the embed code has
not been pasted.

### Stricter variant: `server.py`

`server.py` serves the same pages with a strict Content Security Policy. Paste the embed code into `index.html` as
above, then run it with no arguments; it reads the CMS address and App ID from that tag:

```bash
python3 server.py
# open http://localhost:3555
```

Without pasting anything, set them instead (it fills them into every page): `CMS_URL=http://localhost:8080 APP_ID=<the App's id> python3 server.py`.

## Walk-through

1. First visit: the banner shows. The essential script runs (its purpose does not rest on consent); the others are blocked.
2. Accept: the other two run once the CMS has recorded the choice.
3. **Cookie settings**, switch marketing off: the page reloads, the script stays off and its cookie is cleared. The
   record and any purge request appear in the console.
4. Stop the CMS, switch one purpose off and another on: the "off" applies at once, the "on" runs nothing. Start it
   again and reload: both arrive.
5. Publish a new version that changes a purpose: the banner asks again.
6. Open `http://127.0.0.1:3555`: a different address, so no widget and nothing runs.

[`tests/widget-browser-walkthrough.mjs`](../../../tests/widget-browser-walkthrough.mjs) runs this in headless Chrome.

## On your own site

```html
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
<script type="text/plain" data-consent-category="<purpose id>" src="your-tag.js"></script>
<a href="#" data-dpdp-open>Cookie settings</a>
```

Details are in the [System Integration Guide](../../../docs/guides/system-integration-guide.md).
