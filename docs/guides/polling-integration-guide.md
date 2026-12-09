# Client Polling Integration Guide

**Document Version:** 1.1
**Audience:** Developers integrating downstream systems with TSI DPDP CMS.

---

## 1. Overview

This is a plain interval-polling pattern: your client calls an API on a fixed
interval (e.g. every 30s) and asks "what's new since last time?".

Two client-facing APIs use this pattern:

| API | Endpoint | What you poll for |
|---|---|---|
| Notifications | `/api/v1/client/notification` | Every notification (consent, withdrawal, purge, grievance, breach, expiry) for your fiduciary |
| Purge requests | `/api/v1/client/compliance` | Purge requests targeting your App, so you can confirm downstream deletion |

Both are authenticated the same way as any other App API call: `X-API-Key`
and `X-API-Secret` headers identify exactly one App, which resolves to
exactly one fiduciary server-side. You don't pass a fiduciary ID, and
results are scoped to that fiduciary automatically.

Reference implementations for both live in this repo:

- `examples/integration/scripts/notifications/NotificationListener.java` (with
  `notification-listener.sh` to compile and run it)
- `examples/integration/scripts/purge/PurgeHandler.java` (with `purge-handler.sh`)

### Polling vs. webhooks

If you've also set up the [Webhook Integration Guide](webhook-integration-guide.md),
webhooks get you lower latency, and since v0.5.4 failed deliveries are retried
with backoff for about 14.5 hours (see that guide, section 7), but a delivery
can still end up Failed and events can arrive more than once or out of order.
Polling is unconditionally reliable - so even with webhooks configured, keep a
poll running (at a longer interval, e.g. every few minutes) as your
reconciliation path for anything a webhook delivery would otherwise drop.

## Quick start: your first poll in 5 steps

This gets both polls working with `curl`. The sections after it are the full reference.

**Step 1: Get an API key and secret.** An ADMIN creates one for your App in the console (**API Keys**). Choose the scopes you need: `READ` for `list_notifications`, `WRITE` for `mark_notification_read`, `PURGE` for the purge calls. The console shows the secret once, so copy it then. Until the DPO activates the App (**Apps**), calls with the key are refused with `403` ([System Integration Guide](system-integration-guide.md#the-dpo-activates-your-app-first)). Put the values in your shell:

```bash
export BASE_URL=http://localhost:8080
export API_KEY=<your-key>
export API_SECRET=<your-secret>
```

**Step 2: Fetch unread notifications.**

```bash
curl -s -X POST "$BASE_URL/api/v1/client/notification" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"list_notifications","unread_only":true,"limit":50}'
```

You get a JSON array (empty `[]` if nothing is new). A `401` means the key, the secret or the `READ` scope is wrong.

**Step 3: Mark one handled**, after you have dispatched it (email, SMS, push), so it stops appearing:

```bash
curl -s -X POST "$BASE_URL/api/v1/client/notification" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"mark_notification_read","id":"<id-from-step-2>"}'
```

Run Step 2 again: that notification is gone.

**Step 4: Fetch purge requests, then confirm one.**

```bash
curl -s -X POST "$BASE_URL/api/v1/client/compliance" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"list_purge_requests","status":"PURGE_INITIATED","limit":50}'
```

For each request, delete the user's data in your own system, then write the outcome back (`details` is required and becomes part of the compliance record):

```bash
curl -s -X POST "$BASE_URL/api/v1/client/compliance" \
  -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" \
  -d '{"_func":"update_purge_status","id":"<id-from-above>","status":"PURGE_COMPLETED","details":"Purged from CRM contact table"}'
```

A confirmed request stops appearing in the `PURGE_INITIATED` list.

**Step 5: Run it on a timer.** Wrap Steps 2 to 4 in a loop that runs every 30 seconds, or start from the reference clients in section 4, which already do this:

```bash
BASE_URL=$BASE_URL API_KEY=$API_KEY API_SECRET=$API_SECRET POLL_SECONDS=30 \
  ./examples/integration/scripts/notifications/notification-listener.sh
```

Everything else (response shapes, the other purge statuses, intervals) is in the sections below.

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

`unread_only`, `page`, and `limit` are all optional. You can also filter by
`recipient_type` (`PRINCIPAL` / `DPO` / `APP`), `recipient_id`, or `status`
if you only care about a subset - omitting them (as above) returns every
notification for your fiduciary, across all recipients.

### Response

An array of notification objects:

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

`notification_type` is one of the same values documented in the
[Webhook Integration Guide](webhook-integration-guide.md#notification-types).
`messages` reflects the DPO-configured message bundle for that notification
type and may be `null` if none is configured; it can carry more languages
than the fiduciary's active policy actually supports; a real integration
should pick the one language its recipient wants (the recipient's own
preference), rather than showing every language present in the bundle.

### Marking a notification handled

After you've dispatched a notification (email, SMS, push - your choice of
channel), mark it read so it drops out of future `unread_only` polls:

```json
{ "_func": "mark_notification_read", "id": "ntf_9f8e7d6c" }
```

This is durable server-side (the `read_at` column) - not just in-memory - so
a restarted poller won't re-show notifications it already handled.

### Recommended interval

30 seconds is a reasonable default and what both example clients use. Lower
it if your use case needs faster delivery (e.g. OTP-adjacent flows); there's
no server-side rate limit specific to this endpoint beyond normal API usage.

## 3. Purge Request Polling

Unlike notifications, a purge request's own `status` column is the source of
truth - there's no separate "seen" tracking needed. Once you move a request
out of `PURGE_INITIATED`, it stops matching your poll filter and is never
re-fetched, including across restarts.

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

Results are scoped to purge requests targeting your App, **plus** orphaned
requests with no processor linked at all (`app_id` is `null`). Orphans
aren't necessarily your responsibility, but since no App is linked to them,
they'd otherwise be invisible to every App's poll - treat them as
informational and acknowledge rather than assume you must act.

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

### Confirming a purge

Once you've deleted (or confirmed you have nothing to delete for) the user
in your own system, write the outcome back:

```json
{
  "_func": "update_purge_status",
  "id": "prg_1a2b3c4d",
  "status": "PURGE_COMPLETED",
  "details": "Purged from CRM contact table"
}
```

For a normal integration, `status` is `PURGE_COMPLETED` or `PURGE_FAILED` -
the two example clients above only ever use these. The full set of
meaningful values also includes `PURGE_IN_PROGRESS`, `PURGE_CANCELLED` and
`LEGAL_HOLD_APPLIED` (the DPO Console's own dropdown offers all five). A
`PURGE_CANCELLED` request was withdrawn before the purge ran: it stops matching
the `PURGE_INITIATED` filter, and an App that has already fetched it must not
purge it; see the
[System Integration Guide](system-integration-guide.md#9-confirming-purge-status)
for the caveats around these statuses before using them from an integration.
For an orphan request (`app_id` is `null`) where nothing was ever held,
complete it with a `details` note explaining that, rather than reporting
failure. `details` is required on every call - use it to leave an audit
trail of what was actually done, since it becomes part of the compliance
record.

Leaving a request in `PURGE_INITIATED` (skipping it) simply means it
reappears on your next poll.

### Recommended interval

Purge requests are not latency-sensitive in the same way notifications are;
30 seconds (as shown above) is a reasonable default, but polling every few
minutes is equally fine for most integrations.

## 4. Running the Reference Clients

Both examples are self-contained Java files, built outside the project's
Maven module:

```bash
BASE_URL=http://localhost:8080 API_KEY=<uuid> API_SECRET=<secret> \
POLL_SECONDS=10 ./examples/integration/scripts/notifications/notification-listener.sh

BASE_URL=http://localhost:8080 API_KEY=<uuid> API_SECRET=<secret> \
POLL_SECONDS=10 ./examples/integration/scripts/purge/purge-handler.sh
```

`NotificationListener` just prints what it sees (a placeholder `[NOTIFY]`
line stands in for wherever a real integration would send email/SMS/push).
`PurgeHandler` is interactive - it prompts you, in the terminal, to confirm
whether each purge has actually happened in your system, then writes that
back via `update_purge_status`. Use them as a starting point, not as
production code.
