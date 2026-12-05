# Website with the hosted consent widget

Static pages that collect consent with one script tag served by TSI DPDP CMS. No backend, no API key.

| File | Purpose |
|---|---|
| `index.html` | The widget's script tag, three test scripts held back by purpose, and a "Cookie settings" link |
| `privacy.html` | The privacy notice, written into the page by the widget from the live policy |
| `server.py` | Serves the pages with a strict Content Security Policy. It holds no credentials |
| `page.js`, `gated/`, `site.css` | Demo only |

For a website that already has a backend and its own interface, see [`../website-consent`](../website-consent/).

## Set up

On a local instance (`http://localhost:8080`):

1. **Administrator, Admin -> Apps:** create an App of type **website** with the web address `http://localhost:3555`
   (accepted outside production only).
2. **DPO:** publish the sample policy `examples/policy/website/website_visitor_v1.json` (persona `visitor`), then open
   **App Purposes** and link the App's **visitor** policy with `purpose_site_essential`, `purpose_analytics` and
   `purpose_marketing`.
3. **DPO, activate the widget.** The console screen for this is not built yet, so call the API:

```bash
CMS=http://localhost:8080
APP_ID=<the App's id>
TOKEN=$(curl -s -X POST $CMS/api/v1/admin/operator -H "Origin: $CMS" -H 'Content-Type: application/json' \
  -d '{"_func":"login","identifier":"<DPO email>","password":"<password>"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
widget() { curl -s -X POST $CMS/api/v1/admin/widget -H "Authorization: Bearer $TOKEN" -H "Origin: $CMS" -H 'Content-Type: application/json' -d "$1"; echo; }

widget '{"_func":"save_widget","app_id":"'$APP_ID'","cleanup":{"purpose_analytics":{"cookies":["demo_analytics"]},"purpose_marketing":{"cookies":["demo_marketing"]}}}'
widget '{"_func":"activate_widget","app_id":"'$APP_ID'","not_directed_at_children":true}'
```

A DPO enrolled in MFA gets a challenge instead of a token from `login`; use a local test account.

4. **Run the site:**

```bash
CMS_URL=http://localhost:8080 APP_ID=<the App's id> python3 server.py
# open http://localhost:3555
```

## Walk-through

1. First visit: the banner shows. The essential script runs (its purpose does not rest on consent); the others are blocked.
2. Accept: the other two run once the CMS has recorded the choice.
3. **Cookie settings**, switch marketing off: the page reloads, the script stays off and its cookie is cleared. The
   record and any purge request appear in the console.
4. Stop the CMS, switch one purpose off and another on: the "off" applies at once, the "on" runs nothing. Start it
   again and reload: both arrive.
5. Publish a new version that changes a linked purpose: the banner asks again.
6. Open `http://127.0.0.1:3555`: a different address, so no widget and nothing runs.

[`tests/widget-browser-walkthrough.mjs`](../../../tests/widget-browser-walkthrough.mjs) runs this in headless Chrome.

## On your own site

```html
<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
<script type="text/plain" data-consent-category="<purpose id>" src="your-tag.js"></script>
<a href="#" data-dpdp-open>Cookie settings</a>
```

Details are in the [System Integration Guide](../../../docs/guides/system-integration-guide.md).
