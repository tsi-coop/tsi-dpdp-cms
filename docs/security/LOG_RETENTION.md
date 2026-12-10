# Log and record retention

What the CMS keeps, for how long, and what removes it. Where the code sets no period, the table says "to be confirmed by the DPO". This document does not give legal retention periods.

| Record | Kept | Removed by | Notes |
|---|---|---|---|
| Audit ledger (`audit_logs`) | Forever | Nothing. The table only takes new rows. The database refuses updates, deletes and truncation (`db/18_audit_ledger_integrity.sql`). | The rows are hash-chained, and `verify_audit_chain` checks the chain. Keep for at least 7 years (the audit floor). Moving old rows to a checkable archive is not built yet, so nothing leaves the table. |
| Audit chain check results | Forever | Nothing. They cannot be changed. | |
| Consent records and history | Forever | Nothing in the application | Proof of what the person agreed to. Whether the CMS keeps or erases them is a legal decision, so it is left as is. |
| Purge requests, legal holds, breaches, rights requests, grievances | Forever | Nothing in the application | Period to be confirmed by the DPO. |
| Webhook delivery log (`webhook_deliveries`) | 365 days, for delivered and failed rows | A scheduled cleanup (`WebhookDispatcher`, `KEEP_DELIVERED_DAYS` and `KEEP_FAILED_DAYS`) | Holds the payloads sent, which can contain principal IDs. |
| Notifications | The database refuses to delete one younger than 365 days (`db/18`) | Nothing in the application | |
| Revoked login tokens | Until the token would have expired | Automatic cleanup in `OperatorSessions` | |
| Report exports | Until deleted from the export folder (`TSI_EXPORT_PATH`) | By hand | They may contain principal IDs. Set your own retention for the folder. |
| Backups | Your policy | Your backup schedule | They must be encrypted (see `KEY_MANAGEMENT.md`). |

## What the audit log holds about people

Audit rows keep whatever principal ID the integration sent at the time. The table cannot be changed, so an ID that was once an email address or phone number stays that way. New integrations should send opaque IDs.

## The audit floor and archiving

The 7-year floor means audit rows may leave the live table only after 7 years, and only into an archive that still checks against the chain. Today nothing leaves the table at all, which is stricter than the floor.

When archiving is built, it should use yearly partitions. Build it after any change to the table's layout, so the table is rewritten only once.

## Review

Review this table once a year, and whenever a new log or table is added. Owner: __________
