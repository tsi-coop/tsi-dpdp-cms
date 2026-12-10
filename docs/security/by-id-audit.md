# By-id query audit (cross-tenant access)

What was checked. Every handler that takes a record ID from the request and reads or changes that record. That is about 140 `WHERE ... id = ?` statements across 17 services. For each one: does anything confirm that the record belongs to the caller's fiduciary? And does that hold for all three kinds of caller: operator token, client API key and principal token?

The common pattern. Operator calls were mostly protected: load the record, then compare its fiduciary with the operator's. API keys and principals have no operator role. Several ownership helpers said "allowed" when the role was empty, so those callers skipped the check.

## Findings and status

| # | Where | Problem | Severity | Status |
|---|---|---|---|---|
| 1 | `Compliance.update_purge_status` | An API key could change any fiduciary's purge request (erasure evidence) and fire its webhook. | High | Fixed, tested |
| 2 | `Consent.link_user` | `UPDATE consent_records ... WHERE user_id = ?` was not limited to one fiduciary. Naming another tenant's principal as the "anonymous" ID moved that person's records. | High | Fixed (`AND fiduciary_id = ?`), tested |
| 3 | Client API (`Consent`, `Compliance`, `Grievance`) | The body's `fiduciary_id` won over the API key's own fiduciary. | High | Fixed for every function that calls the ownership helper (reads, withdraw, erasure, purge, record_consent, record_parent_consent, link_user). The central rewrite of the body value is always on (see below). |
| 4 | `Policy.get_policy` | No ownership check. Any caller could read any fiduciary's policy, drafts included. | Medium-High | Fixed, tested |
| 5 | Ownership helpers in `Compliance`, `Grievance`, `Consent` | `callerRole == null` (API key or principal) skipped the check. | Medium-High | Fixed: one shared rule, `InputProcessor.callerOwns` |
| 6 | `Notification.mark_notification_read` | Updated by ID with no owner check. Breach read receipts are compliance evidence. | Medium | Fixed, tested |
| 7 | Principal tokens on `get_grievance`, `get_consent_record_details` | A principal could read another principal's record by ID, in the same fiduciary. | Medium (needs a known UUID) | Fixed, tested |
| 8 | `assign_purge_request`, `assign_grievance` | The assignee could be another fiduciary's operator. | Low-Medium | Fixed: the assignee must be an active operator of the same fiduciary. Tested. |
| 9 | `Audit.get_audit_log` | A log row with no `fiduciary_id` skipped the check. | Low | Fixed: platform-level rows are ADMIN-only. Tested. |

## The shared rule

`InputProcessor.callerOwns(req, recordFiduciaryId)`:

* ADMIN: allowed.
* Everyone else: allowed only if the fiduciary their credential binds them to is the record's fiduciary. That fiduciary is:
  - for an operator, their own (`operators.fiduciary_id`);
  - for a principal token, its `fid` claim;
  - for an API key, the key's (`api_keys.fiduciary_id`), only after the key and secret are checked.

  It is never taken from the request body.
* Refused: a caller that cannot be resolved, an account with no fiduciary, or a record with no fiduciary.

`RecordOwnership` holds the rule itself, and is unit tested.

## Changes callers will notice

* An API key that sends another fiduciary's `fiduciary_id` now gets 403 on the functions above. It used to succeed. A caller that leaves `fiduciary_id` out, or sends its own, sees no change.
* `get_policy` returns 403 for another fiduciary's policy. Each caller, including the rights app and the tour pages, reads only its own.
* `mark_notification_read` returns 404, not 200, when the caller cannot see the notification.

## Left as is, on purpose

* The central body rewrite for the client API (`AccessControl.checkClient`) is always on. It replaces a foreign `fiduciary_id` and fills in a missing one. Functions that take the fiduciary from the body without calling the ownership helper rely on it: `Wallet`, `Principal` and `Notification.list_notifications`.
* Follow-up statements such as `UPDATE ... WHERE id = ?` run only after the ownership check passed, so they are safe today. Adding `AND fiduciary_id = ?` to them is optional hardening.
* A caller without access to a record gets 403, which confirms the ID exists. Returning 404 for everything would hide that. Not changed.
* `Notification.post` fails with a 500 when a principal token leaves out `fiduciary_id`. It is not a security issue, and the fill-in step avoids it.
* `Wallet` (sync tokens) and the public `Principal` functions were read but not changed.
