# Log and record retention

What the CMS keeps, for how long, and what removes it. Where the code sets no period, the table says "to be confirmed by the DPO". This document does not give legal retention periods.

| Record | Kept | Removed by | Notes |
|---|---|---|---|
| Audit ledger (`audit_logs`) | Forever | Nothing. The table only takes new rows. The database refuses updates, deletes and truncation (`db/18_audit_ledger_integrity.sql`). | The rows are hash-chained, and `verify_audit_chain` checks the chain. Moving old rows to a checkable archive is not built, so nothing leaves the table. |
| Audit chain check results | Forever | Nothing. They cannot be changed. | |
| Consent records and history | Forever | Nothing in the application | Proof of what the person agreed to (s.6(10)). Kept after erasure: they hold only the opaque principal ID. |
| Purge requests, legal holds, breaches, rights requests, grievances | Forever | Nothing in the application | Period to be confirmed by the DPO. On erasure, grievance and request text and files, nominee details and guardian proof are cleared (`ErasureScrub`); the rows and the ID stay. |
| Webhook delivery log (`webhook_deliveries`) | 365 days, for delivered and failed rows | A scheduled cleanup (`WebhookDispatcher`, `KEEP_DELIVERED_DAYS` and `KEEP_FAILED_DAYS`) | Holds the payloads sent, which can contain principal IDs. |
| Notifications | The database refuses to delete one younger than 365 days (`db/18`) | Nothing in the application | |
| Revoked login tokens | Until the token would have expired | Automatic cleanup in `OperatorSessions` | |
| Report exports | Until deleted from the export folder (`TSI_EXPORT_PATH`) | By hand | They may contain principal IDs. Set your own retention for the folder. |
| Backups | Your policy | Your backup schedule | They must be encrypted (see `KEY_MANAGEMENT.md`). |

## What the audit log holds about people

Audit rows keep whatever principal ID the integration sent at the time. The table cannot be changed, so an ID that was once an email address or phone number stays that way. New integrations should send opaque IDs.

Viewing a person's records is logged too (`PERSONAL_DATA_VIEWED`): who looked, what was opened and the principal ID, never the data. These entries are kept like the rest and add to the size of the table.

## Minimum period and archiving

The DPDP Rules ask a Data Fiduciary to keep logs of processing for at least 1 year. Nothing in the CMS removes its own records, so this is met. Past that, how long to keep each record is for your counsel to set. Records past that period can be exported and archived. Audit rows can leave the live table only into an archive that still checks against the chain.

When archiving is built, it should use yearly partitions. Build it after any change to the table's layout, so the table is rewritten only once.

## Review

Review this table once a year, and whenever a new log or table is added. Owner: __________
