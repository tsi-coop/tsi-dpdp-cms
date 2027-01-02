# Client Polling Integration Guide

Document version: 1.3
Audience: developers who connect their systems to TSI DPDP CMS.

---

## 1. Overview

Your system calls the CMS on a fixed interval, say every 30 seconds, and asks what is new.

Two APIs work this way:

| API | Endpoint | What you poll for |
|---|---|---|
| Notifications | `/api/v1/client/notification` | Every notification for your fiduciary: consent, withdrawal, purge, grievance, breach, expiry. |
| Purge requests | `/api/v1/client/compliance` | Purge requests for your App, so you can confirm you deleted the data. |

Both use the same login as any other App call. The `X-API-Key` and `X-API-Secret` headers name one App. The CMS works out the fiduciary from it. You do not send a fiduciary ID, and you only see your own fiduciary's data.

Breach notices: the CMS raises `BREACH_NOTIFICATION` for each affected person, but holds no contact details. Your system must send the message to the person.

Sample clients for both are in this repository:

- `examples/backend/notifications/notification-listener.py`;
- `examples/backend/purge/purge-handler.py`.

### Polling vs. webhooks

Webhooks are faster. See the [Webhook Integration Guide](webhook-integration-guide.md). Since v0.5.4 a failed delivery is retried for about 14.5 hours. But a delivery can still fail in the end, and events can arrive twice or out of order.

Polling does not lose anything. So keep a poll running even if you use webhooks, at a longer interval such as every few minutes. It catches whatever a webhook missed.

## Quick start: your first poll in 5 steps

These steps get both polls working with `curl`. The sections after them are the full reference.

Step 1: get an API key and secret. An ADMIN creates one for your App in the console, under API Keys. Pick the scopes you need: `READ` for `list_notifications`, `WRITE` for `mark_notification_read`, and `PURGE` for the purge calls. The console shows the secret once, so copy it then. Until the DPO activates the App (under Apps), every call with the key gets `403`. See the [System Integration Guide](system-integration-guide.md#the-dpo-activates-your-app-first). Put the values in your shell:

```bash
export BASE_URL=http://localhost:8080
export API_KEY=<your-key>
export API_SECRET=<your-secret>
```

Step 2: fetch unread notifications.

```bash
curl -s -X POST "$BASE_URL/api/v1/client/notification" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"list_notifications","unread_only":true,"limit":50}'
```

You get a JSON array. It is empty, `[]`, if nothing is new. A `401` means the key, the secret or the `READ` scope is wrong.

Step 3: mark one as handled, once you have sent it on by email, SMS or push. It then stops appearing.

```bash
curl -s -X POST "$BASE_URL/api/v1/client/notification" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"mark_notification_read","id":"<id-from-step-2>"}'
```

Run step 2 again. That notification is gone.

Step 4: fetch purge requests, then confirm one.

```bash
curl -s -X POST "$BASE_URL/api/v1/client/compliance" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"list_purge_requests","status":"PURGE_INITIATED","limit":50}'
```

For each request, delete the person's data in your own system. Then report the result. `details` is required and becomes part of the compliance record.

```bash
curl -s -X POST "$BASE_URL/api/v1/client/compliance" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"update_purge_status","id":"<id-from-above>","status":"PURGE_COMPLETED","details":"Purged from CRM contact table"}'
```

A confirmed request drops out of the `PURGE_INITIATED` list.

Step 5: run it on a timer. Put steps 2 to 4 in a loop that runs every 30 seconds. Or start from the sample clients in section 4, which already do this:

```bash
BASE_URL=$BASE_URL API_KEY=$API_KEY API_SECRET=$API_SECRET POLL_SECONDS=30 \
  python3 examples/backend/notifications/notification-listener.py
```

The rest of this guide covers the response formats, the other purge statuses and the intervals.

---

## 2. Notification Polling

### Request

`POST /api/v1/client/notification`

```json
{
  "_func": "list_notifications",
  "unread_only": true,
  "page": 1,
  "limit": 50
}
```

`unread_only`, `page` and `limit` are optional. You can also filter by `recipient_type` (`PRINCIPAL`, `DPO` or `APP`), `recipient_id` or `status`. Without filters, as above, you get every notification for your fiduciary.

### Response

A list of notifications:

```json
[
  {
    "id": "ntf_9f8e7d6c",
    "recipient_type": "PRINCIPAL",
    "recipient_id": "c-555",
    "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
    "notification_type": "PURGE_CONFIRM_NOTIFICATION",
    "created_at": "2026-08-15T09:12:03.400Z",
    "messages": {
      "en": "Your data purge request has been completed.",
      "hi": "आपका डेटा purge अनुरोध पूरा हो गया है।"
    }
  }
]
```

`notification_type` takes the values listed in the [Webhook Integration Guide](webhook-integration-guide.md#notification-types).

`messages` holds the text the DPO set for that type. It is `null` if the DPO set none. A breach notification is different: its text also carries the details of that breach, so send it as it is. It may hold more languages than the policy uses. Send the person one message, in the language they prefer, not all of them.

### Marking a notification handled

After you send a notification on, mark it read. It then drops out of later `unread_only` polls:

```json
{ "_func": "mark_notification_read", "id": "ntf_9f8e7d6c" }
```

The CMS saves this in the database (the `read_at` column). So a poller that restarts will not see handled notifications again.

### Recommended interval

30 seconds is a good default, and it is what both sample clients use. Poll more often if you need faster delivery, for example around OTPs. This endpoint has no special rate limit.

## 3. Purge Request Polling

A purge request needs no "seen" marker. Its `status` is the record. Once you move a request out of `PURGE_INITIATED`, your poll no longer finds it, even after a restart.

### Request

`POST /api/v1/client/compliance`

```json
{
  "_func": "list_purge_requests",
  "status": "PURGE_INITIATED",
  "page": 1,
  "limit": 50
}
```

You get the purge requests for your App. You also get orphan requests, which have no App (`app_id` is `null`). They are not always yours to act on. They are shown to every App so that someone sees them. Treat them as information.

### Response

```json
[
  {
    "id": "prg_1a2b3c4d",
    "user_id": "c-555",
    "purpose_id": "prp_marketing_01",
    "app_id": "app_crm",
    "fiduciary_id": "8f2c1a90-1234-4a11-9e00-abcdef123456",
    "trigger_event": "CONSENT_REVOKED",
    "initiated_at": "2026-08-15T09:12:03.512Z"
  }
]
```

`trigger_event` says what raised the request. After an erasure request it is `ErasureRequest`. Since v0.6.2 an erasure also reaches purposes that rest on data the person gave you themselves (s.7(a)). See the [System Integration Guide](system-integration-guide.md#8-erasure-requests-and-the-purge-lifecycle).

### Confirming a purge

Delete the person's data in your system, or check that you hold none. Then report it:

```json
{
  "_func": "update_purge_status",
  "id": "prg_1a2b3c4d",
  "status": "PURGE_COMPLETED",
  "details": "Purged from CRM contact table"
}
```

Most integrations only send `PURGE_COMPLETED` or `PURGE_FAILED`. The sample clients use only these two.

The other values are `PURGE_IN_PROGRESS`, `PURGE_CANCELLED` and `LEGAL_HOLD_APPLIED`. The DPO console offers all five.

- `PURGE_CANCELLED` means the request was withdrawn before the purge ran. It leaves the `PURGE_INITIATED` list. If you already fetched it, do not purge.
- `LEGAL_HOLD_APPLIED` from your App reports data you must keep by law. The request stays open.

Read the [System Integration Guide](system-integration-guide.md#9-confirming-purge-status) before you send these from your App.

For an orphan request where you never held the data, complete it with a `details` note that says so. Do not report a failure.

`details` is required every time. Say what you actually did. It becomes part of the compliance record.

If you skip a request and leave it in `PURGE_INITIATED`, it comes back on your next poll.

### Recommended interval

Purge requests are not urgent like notifications. 30 seconds is fine. Every few minutes is fine for most systems too.

## 4. Running the Reference Clients

Both samples are single Python files. They need Python 3.8 or later and nothing else.

```bash
BASE_URL=http://localhost:8080 API_KEY=<uuid> API_SECRET=<secret> \
POLL_SECONDS=10 python3 examples/backend/notifications/notification-listener.py

BASE_URL=http://localhost:8080 API_KEY=<uuid> API_SECRET=<secret> \
POLL_SECONDS=10 python3 examples/backend/purge/purge-handler.py
```

The notification listener prints what it finds. A `[NOTIFY]` line stands in for the email, SMS or push a real system would send.

The purge handler asks you, in the terminal, whether each purge has happened in your system. Then it reports the answer with `update_purge_status`.

Use them as a starting point, not as production code.
