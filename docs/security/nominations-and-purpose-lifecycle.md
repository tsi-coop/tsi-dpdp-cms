# Nominations, purpose lifecycle and withdrawal implications (v0.6, part B of "Data Principal rights")

Migration `db/24_nominations_and_purposes.sql`. Services: `Rights` (nominations), the new `Purpose`, and additions to `Consent`.

## Nominations (DPDP s.14)

A person can nominate someone to use their rights if they die or can no longer act.

* What the CMS does. It records the nomination. It gives the nominee no access. The DPO checks any later claim.
* Stored encrypted. The nominee's name and contact use the same database encryption as operator email addresses. The audit trail records `NOMINATION_CREATED` and `NOMINATION_REVOKED` with the nomination ID only, never the nominee's details.
* Who sees what.
  - The principal sees what they entered.
  - A DPO or ADMIN sees the name and a masked contact (`a***@example.com`, `********3210`). It shows on the Principals (consent review) page once a principal is searched.
  - An OPERATOR sees nothing.
  - Only the principal, or an API key naming them, can create or revoke a nomination.
* Rules.
  - The name is 2 to 100 characters.
  - The contact is an email address or a phone number.
  - The relationship is optional.
  - The end date is optional. It must be in the future, and at most 10 years away.
  - A future start date makes the nomination PENDING.
  - A principal can have at most 5 current nominations.
* Status: PENDING, ACTIVE, EXPIRED or REVOKED. A daily job (`NOMINATION_SWEEP`) expires nominations past their end date, and activates PENDING ones whose start date has come. The status shown is also worked out from the dates when it is read.
* Functions: `create_nomination`, `list_nominations`, `revoke_nomination` (`/api/v1/client/rights`).

## Purpose lifecycle

Functions:

- in the DPO console: `close_purpose`, `reopen_purpose`, `set_purpose_state`, `list_purpose_lifecycle`;
- for the portal and apps: `list_closed_purposes`.

Permissions: `purposes:manage` (DPO) and `purposes:read` (OPERATOR). The migration adds them to existing roles.

Closing a purpose does this:

1. It records the purpose as CLOSED, with a written reason of at least 10 characters in the audit log. No new consent can be given for it.
2. It withdraws the purpose from every principal whose active consent grants it. It uses the normal path for withdrawing part of a consent:
   - the history is chained (`supersedes_record_id`, capture mechanism `PURPOSE_CLOSED`);
   - the action stays `CONSENT_WITHDRAWN`, so retention handling works unchanged;
   - each principal gets a `PURPOSE_CLOSED_NOTIFICATION`.
3. The retention engine then raises the purge once the purpose's retention period has run.
4. That purge has `action` = ERASE. Closing always means erase. An `action` sent to `close_purpose` is ignored, because de-identified data can still be personal data unless it is fully anonymised.
   - New closures always get `ERASE`. A purge already marked `DE_IDENTIFY` keeps it.
   - Processors see the action in `get_purge_request`, `list_purge_requests` and the purge webhook.
   - A principal's own erasure request is always ERASE.

Granting a closed purpose in `record_consent`, or from the wallet, is refused with 403. Declining it, and granting other purposes, still works. This is always on.

Reopening allows new grants. It does not bring back old consents; people opt in afresh.

Large tenants. One call handles up to 2,000 principals. If there are more, the answer says `more_to_process`, and the DPO presses the button again. Closing is safe to repeat. It keeps the action already chosen unless a new one is named.

## Withdrawal implications

`get_withdrawal_implications` (`/api/v1/client/consent`, with `policy_id` and optional `purpose_ids` and `language`) answers, for each purpose:

- whether it is needed for the service;
- what happens if consent is withdrawn;
- the legal basis;
- what may be kept, and for how long.

It is built from the published policy: `is_mandatory_for_service`, `legal_basis`, `retention_policy` and `retention_duration_*`. A policy may give its own `withdrawal_consequence` text per purpose; otherwise a plain default is used.

The rights portal shows it before a withdrawal. If it cannot be loaded, the withdrawal still goes ahead, because withdrawing is a right.

## What it looks like

* Rights portal. A Nominee section under My Rights (add, list, revoke). Closed purposes show as closed, and are switched off in Manage Consent. The consequences show before a withdrawal.
* DPO console. On the ROPA page, each activity that comes from a policy purpose shows whether the purpose is open or closed, and how many people have consented. It offers Close purpose and Reopen.
  - Close purpose opens a guided flow: Close, Revise policy, Publish, Approve, Done. It carries the closure through to a live policy without the purpose.
  - A half-finished closure shows Finish closing, and picks up at the right step.
  - A closed purpose still in the published policy is flagged.

## Revising the policy after a purpose is closed

Closing records the state. It does not edit the published policy.

1. Revise policy (`draft_policy_without_purpose`) shows a preview of the policy without the purpose.
2. It then creates a DRAFT at the next version (1.0 becomes 1.1), with the purpose removed from every language.
3. Publishing the draft sends it for review.
4. When its RoPA entries are approved, it goes live and replaces the old version, which is archived. The RoPA activity for the closed purpose is retired then.

Other versions of the same policy no longer count as a publishing conflict. Migration `db/28_one_live_policy_version.sql` makes the database itself refuse a second live version of a policy. Only a DPO or ADMIN can revise. Repeating it returns the existing draft.

## Decisions

The plan proposed open-ended consent with a named quarterly purpose review (DD-01, DD-05). This was not adopted, in 0.6.2. Consent keeps expiring at the end of each purpose's retention period, and the person is told 5 days before. The Act asks for no fixed review. The DPO closes a purpose with the lifecycle above when it is no longer needed (s.8(7)). See [Accepted Differences](../specs/features.md#accepted-differences).

## Not done

* Asking everyone again after a policy change was added later, in v0.6.2, in a different form from the one planned here. See [Knowing when to ask again](../guides/system-integration-guide.md#knowing-when-to-ask-again).
* Notification texts are in English only.
* An overdue count on the DPO dashboard, and report exports, for rights requests.
* The OpenAPI document (`docs/api/openapi.yaml`) covers only the client functions: nominations under `/rights`, `list_closed_purposes` under `/purpose`, and `get_withdrawal_implications`. The DPO console functions (`close_purpose`, `reopen_purpose`, `list_purpose_lifecycle`, `draft_policy_without_purpose`) are for staff only, and are described here instead.
