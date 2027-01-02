# Webhook Integration Guide

Document version: 1.3
Applies to: TSI DPDP CMS v0.4.8 and later. Address checks came in v0.5.0; retries and the delivery list in v0.5.4.

---

## In plain words

A webhook is a call the CMS makes to your system when something happens. You give it a web address and a secret. The CMS sends each event to that address and signs it with the secret. Your system checks the signature, answers, and acts.

For example, when the CMS asks for a customer's data to be erased, your system hears of it at once.

Webhooks need a public `https` address. If you cannot offer one, use [polling](polling-integration-guide.md).

## 1. Overview

A webhook lets the CMS tell your system about an event as it happens. It covers notifications, purges and OTP delivery. Without it, you would poll `list_notifications` and the purge list.

Since v0.5.4, a webhook is delivered at least once, with retries:

- The CMS saves every `NOTIFICATION` and `PURGE` event before it sends it.
- If a delivery fails (a timeout, a non-2xx answer, a DNS error), the CMS tries again later. See section 7.
- If the last try fails, the delivery is marked Failed. The CMS writes one `WEBHOOK_DELIVERY_FAILED` audit entry. The delivery appears under DPO Console → Compliance → Webhook Deliveries, where the DPO can send it again.
- A delivery can arrive more than once, so your endpoint must ignore repeats. See section 3.

The notification or purge request exists whether or not the webhook gets through. So polling stays the reliable source. Use webhooks for speed, on top of polling, not instead of it.

The `OTP` webhook is different. It is sent once and never retried. See section 7.

## Quick start: your first webhook in 6 steps

These steps get one webhook working end to end. The sections after them are the full reference.

Step 1: write a receiver. Save this as `receiver.js`. It needs Node 18 or later, and no packages.

```js
// receiver.js - minimal TSI DPDP CMS webhook receiver
const http = require('http');
const crypto = require('crypto');

const SECRET = process.env.WEBHOOK_SECRET;          // the secret you will enter in the console
if (!SECRET) throw new Error('Set WEBHOOK_SECRET');
const seen = new Set();                              // use a database or Redis in production

http.createServer((req, res) => {
  if (req.method !== 'POST') { res.writeHead(405).end(); return; }

  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(chunks);               // the exact bytes that were signed

    // 1. Verify the signature (HMAC-SHA256 of the raw body)
    const [scheme, hash] = (req.headers['x-tsi-signature'] || '').split('=');
    const expected = crypto.createHmac('sha256', SECRET).update(raw).digest('hex');
    const ok = scheme === 'sha256' && hash && hash.length === expected.length &&
               crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(expected));
    if (!ok) { res.writeHead(401).end(); return; }

    // 2. De-duplicate: a retry carries the same delivery_id
    const event = JSON.parse(raw);
    if (seen.has(event.delivery_id)) { res.writeHead(200).end(); return; }
    seen.add(event.delivery_id);

    // 3. Answer 2xx straight away, then do the real work
    res.writeHead(200).end();
    console.log(event.event_type, event.delivery_id, JSON.stringify(event.data));
  });
}).listen(process.env.PORT || 3000, () => console.log('listening'));
```

Run it with a secret of your choice:

```bash
WEBHOOK_SECRET=choose-a-secret node receiver.js
```

It does the three things every receiver must do:

- check the signature against the raw body;
- ignore a repeat `delivery_id`;
- answer `2xx` quickly. The CMS waits at most 10 seconds.

Step 2: make it reachable over HTTPS. The CMS only calls public `https://` addresses. It refuses `localhost`, private network addresses and plain `http://`, even for a local test. Put the receiver behind HTTPS on a public name. For a quick test, use a tunnelling tool that gives you an `https://` address.

Step 3: register it. In the DPO console, go to Settings -> Webhooks and pick Notification Webhook. Enter your HTTPS address and the secret from step 1. Click Save, then Activate.

Step 4: cause an event. For example, withdraw a consent in the Rights Portal, or run the consent flow from the [System Integration Guide](system-integration-guide.md).

Step 5: check it arrived. Your receiver prints a line like `notification_created <delivery_id> {...}`.

Step 6: check the CMS agrees. Open Compliance -> Webhook Deliveries. The delivery should say Delivered. If it says Retrying or Failed, the Last result column says why. For example, `HTTP 401` means the signature check failed. Make sure both sides use the same secret, and that you check the raw body, not a re-built copy.

The sections below cover event types, payloads, retry timing and the Webhook Deliveries view. Set up polling too, as a safety net. See the [Client Polling Integration Guide](polling-integration-guide.md).

---

## 2. Supported Events

You set up webhooks per category. Each category has its own address and its own signing secret.

| Category | `event_type` | Sent when |
|---|---|---|
| `NOTIFICATION` | `notification_created` | Any notification is created: consent, withdrawal, erasure, purge, grievance, breach, expiry. See the types below. |
| `NOTIFICATION` | `policy_reconsent_required` | A policy version goes live that asks people to answer again. A purpose was added or changed, or the DPO chose "ask everyone again". Sent once per version, not once per person. |
| `PURGE` | `purge_request_created` | A purge request is created. |
| `PURGE` | `purge_request_status_updated` | A purge request's status changes, for example to completed, cancelled or legal hold. |
| `OTP` | `principal_otp_requested` | An OTP is created for a Rights Management App login. Only when the OTP mode is Email or Mobile, not Dummy. |

### Notification types

The `data.notification_type` field of a `notification_created` event says what kind of notification it is:

`CONSENT_GIVEN_NOTIFICATION`, `WITHDRAWAL_ACKNOWLEDGMENT`,
`ERASURE_REQUESTED_NOTIFICATION`, `PURGE_INIT_NOTIFICATION`,
`PURGE_CONFIRM_NOTIFICATION`, `PURGE_ONHOLD_NOTIFICATION`,
`EXPIRY_NOTIFICATION`, `GRIEVANCE_SUBMITTED_NOTIFICATION`,
`GRIEVANCE_RESOLVED_NOTIFICATION`, `GRIEVANCE_ESCALATED_NOTIFICATION`,
`GRIEVANCE_ASSIGNED_NOTIFICATION`, `BREACH_NOTIFICATION`,
`EARLIER_CONSENT_NOTIFICATION`.

You cannot pick single types. The `NOTIFICATION` category sends all of them. Your endpoint should branch on `data.notification_type`.

Breach notices: the CMS raises `BREACH_NOTIFICATION` for each affected person, but holds no contact details. Your system must send the message to the person.

## 3. Payload Structure

Every webhook is a `POST` with a JSON body.

### Headers

| Header | Description |
|---|---|
| `Content-Type` | `application/json` |
| `X-TSI-Signature` | `sha256=<hex>`, an HMAC-SHA256 signature to check. See section 4. |
| `X-TSI-Delivery-Id` | The delivery's ID. The same as `delivery_id` in the body, and the same on every retry. |
| `X-TSI-Delivery-Attempt` | `1` for the first send, `2` and up for retries. |

There is no timestamp header. The timestamp is inside the JSON.

Ignore repeats by `delivery_id`. A retry sends the same body again, with the same `delivery_id` and `timestamp`. So a delivery you already handled can arrive again, for example when your `2xx` answer was lost.

### Envelope

Every event has the same outer shape:

```json
{
  "event_type": "notification_created",
  "delivery_id": "<uuid>",
  "fiduciary_id": "<uuid>",
  "timestamp": "2026-08-15T09:12:03.512Z",
  "data": { }
}
```

Every event has a `delivery_id` since v0.5.4. The examples below leave it out to save space.

### Example: `notification_created`

```json
{
  "event_type": "notification_created",
  "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
  "timestamp": "2026-08-15T09:12:03.512Z",
  "data": {
    "id": "ntf_9f8e7d6c",
    "recipient_type": "PRINCIPAL",
    "recipient_id": "c-555",
    "notification_type": "PURGE_CONFIRM_NOTIFICATION",
    "created_at": "2026-08-15T09:12:03.400Z",
    "messages": {
      "en": "Your data purge request has been completed.",
      "hi": "आपका डेटा purge अनुरोध पूरा हो गया है।"
    }
  }
}
```

`messages` holds the text the DPO set for that type. It is `null` if the DPO set none.

### Example: `policy_reconsent_required`

Sent once on the `NOTIFICATION` webhook, when the version goes live. It names nobody. To find who still needs to answer, use `get_active_consent`, or `reconsent_needed` from `validate_consent`. Then ask them yourself.

```json
{
  "event_type": "policy_reconsent_required",
  "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
  "timestamp": "2026-08-15T09:12:03.512Z",
  "data": {
    "policy_id": "pol-web",
    "policy_version": "2.0",
    "previous_version": "1.0",
    "ask_everyone_again": false,
    "purposes": [ { "purpose_id": "purpose_analytics", "why": "CHANGED" } ]
  }
}
```

If the DPO gave a reason, `ask_again_reason` is added. `why` is `NOT_ANSWERED` (a new purpose), `CHANGED` or `ASK_EVERYONE_AGAIN`.

### Example: `purge_request_created`

```json
{
  "event_type": "purge_request_created",
  "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
  "timestamp": "2026-08-15T09:12:03.512Z",
  "data": {
    "id": "prg_1a2b3c4d",
    "user_id": "c-555",
    "purpose_id": "prp_marketing_01",
    "app_id": "app_crm",
    "trigger_event": "CONSENT_REVOKED",
    "status": "PURGE_INITIATED"
  }
}
```

### Example: `purge_request_status_updated`

```json
{
  "event_type": "purge_request_status_updated",
  "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
  "timestamp": "2026-08-15T09:20:11.001Z",
  "data": {
    "id": "prg_1a2b3c4d",
    "status": "PURGE_COMPLETED",
    "details": "Purged across 3 downstream systems.",
    "user_id": "c-555"
  }
}
```

### Example: `principal_otp_requested`

```json
{
  "event_type": "principal_otp_requested",
  "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
  "timestamp": "2026-08-15T09:25:44.221Z",
  "data": {
    "user_id": "c-555",
    "otp_mode": "EMAIL_OTP",
    "message": "Your verification code is 483920"
  }
}
```

The payload carries only the `user_id`, the principal ID your application uses. It has no email address or phone number. If you use opaque IDs, as we recommend, look up the person's email or mobile in your own system, then send the code. The CMS never needs the contact address.

This payload is sensitive: it contains the OTP. Your endpoint must use HTTPS (the CMS insists; see section 5). Do not log the raw body.

## 4. Security & Verification

Every webhook is signed with HMAC-SHA256, so you can check it came from the CMS.

How to check:

1. Take the raw JSON body, exactly as it arrived.
2. Compute `HMAC-SHA256(body, secret)` with your signing secret.
3. Write the result as lowercase hex.
4. Compare it with the value after `sha256=` in the `X-TSI-Signature` header.

Only the raw body is signed. Some systems sign `timestamp + "." + body`; this one does not. The header has no version scheme beyond the `sha256=` prefix.

### Node.js example

```js
const crypto = require('crypto');

// You MUST verify against the raw request bytes, not a re-serialized
// object, so use an express.raw() / raw-body middleware on this route so
// req.body is a Buffer, not a parsed object (JSON.stringify(parsedObject)
// is not guaranteed to match the original byte-for-byte).
function verifyWebhook(rawBody, signatureHeader, secret) {
  const [scheme, hash] = signatureHeader.split('=');
  if (scheme !== 'sha256' || !hash) return false;

  const expected = crypto
    .createHmac('sha256', secret)
    .update(rawBody) // Buffer of the raw request body
    .digest('hex');

  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(expected));
}
```

### Secret management

- You choose the secret when you set up the webhook. The system does not create one.
- The CMS stores it encrypted and never shows it again. The settings page only says whether a secret is set.
- If you leave the secret blank on a later save, the old one stays. A secret is required the first time you turn a category on.
- To change a secret, save a new one. The old one stops working at once, so plan a short switch-over.

## 5. Endpoint Requirements

Your webhook address must use HTTPS. The CMS refuses other addresses when you save them.

The CMS also looks up your host name. It refuses the address if any address the name points to is not on the public internet: loopback, private (including IPv6 `fc00::/7`), link-local, carrier NAT (`100.64.0.0/10`), multicast, documentation, benchmarking or reserved ranges, or an IPv6 address that wraps one of these. Link-local covers cloud metadata addresses such as `169.254.169.254`. It checks when you save, and again before every delivery. Each delivery connects to the exact address it checked, so a DNS answer that changes in between cannot send it elsewhere. The certificate is still checked against your host name. Use an HTTPS address that resolves publicly.

The CMS does not follow redirects. A `3xx` answer counts as a failed delivery, and is retried like any other failure. Give the final address, not one that redirects.

If the operator has set `WEBHOOK_ALLOWED_HOSTS`, your host must be on that list, both when you save and when the CMS sends. Ask them to add it.

## 6. Setting Up a Webhook

1. Go to DPO Console → Settings → Webhooks.
2. Pick the card for the category: Notification Webhook or Purge Webhook. The OTP webhook is set up separately, under Rights Management App, and only applies when the OTP mode is Email or Mobile.
3. Enter your Webhook URL. It must use HTTPS.
4. Enter a Secret.
5. Click Save, then Activate.

Only a DPO can set up webhooks, not an Operator. A fiduciary can only set up its own.

## 7. Delivery Behavior

- Delivery runs in the background. It never holds up or breaks the action that caused the event.
- The connect timeout is 5 seconds. The whole request times out after 10. A non-`2xx` answer, a timeout or a connection error counts as a failed try.
- Retries. A failed try is repeated after 1 minute, 5 minutes, 30 minutes, 2 hours and 12 hours. That is up to 6 tries over about 14.5 hours. The address and secret are read again on every try. So fixing a wrong address, or changing the secret, also helps deliveries still being retried. A retry sends the same body with the same `delivery_id`.
- When the retries run out, the delivery is marked Failed and one `WEBHOOK_DELIVERY_FAILED` entry goes into the audit log.
  - Failed deliveries appear under Compliance → Webhook Deliveries, with the last error.
  - Once your endpoint works again, click Retry. It starts a fresh set of tries.
  - The list shows the newest first, 30 per page. Use Previous and Next. Filter by Failed, Retrying, Delivered or All.
  - Failed entries are kept for 90 days, delivered ones for 7.
  - If a webhook is turned off or removed, deliveries still waiting are not sent. They end up Failed.
- Order is not guaranteed. A retried event can arrive after a later one. For example, a `purge_request_status_updated` can arrive after a newer status. When order matters, trust the state, such as the purge request's current status from polling, not the arrival order.
- OTP events are never retried or stored. They contain the code, so they are not saved, and a late code is useless anyway. A failed OTP webhook is logged as `WEBHOOK_DELIVERY_FAILED`, and the person can ask for a new code.
- Polling is your catch-up. If your endpoint is down for longer than the retry window, or a delivery fails, use `list_notifications` and the purge list. See the [Client Polling Integration Guide](polling-integration-guide.md).

## 8. Testing

1. While developing, create a temporary endpoint, for example on [Webhook.site](https://webhook.site).
2. Register it in DPO Console → Settings, with a test secret. It must use HTTPS and resolve publicly. `http://localhost` and private addresses are refused.
3. Cause an event. For example, withdraw a consent, or ask for a purge or erasure in the Principal Portal.
4. Look at the payload and the `X-TSI-Signature` header. Check the signature yourself with the secret you set.
