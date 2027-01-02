# Compliance Engine Guide

Document version: 1.0
Audience: DPOs and developers who need to know when the CMS asks for data to be erased, and why.

The compliance engine decides what is due for erasure and asks your systems to do it. The CMS asks and records. Your systems do the erasing.

## When it runs

| Run | When |
|---|---|
| Nightly | Once a day, by itself, for every organisation. |
| On demand | The DPO opens Compliance and clicks Run Compliance Check, for everyone or for one person. |

The CMS looks for waiting jobs every 2 minutes. So a run on demand takes a few minutes to show.

It acts on two things: erasure requests and retention periods that have ended.

## Erasure requests

A request can come from your application (`erasure_request`) or the rights portal. The next run raises purge requests (`PURGE_INITIATED`, trigger `ErasureRequest`).

| Purpose | Purge request? |
|---|---|
| Rests on consent, granted now or withdrawn earlier | Yes |
| Data the person gave of their own accord (s.7(a)), such as a delivery address | Yes |
| Other s.7 grounds, or a legal obligation | No. The ground still applies after the request. |

There is one request for each purpose and each App that checked, collected or is linked to it. A purpose with no App is still recorded, so the DPO sees it.

## Retention periods

Each purpose in your policy has a period and a start event. The engine works this out for the purposes in the person's consent record.

| `retention_start_event` | The period is counted from |
|---|---|
| `COLLECTION` | The day consent was first given. |
| `CESSATION` | The day consent was withdrawn. |

- Five days before a period ends, the next run raises a reminder for the person. Your application delivers it.
- After it ends, the next run raises purge requests (trigger `ConsentExpiry`).
- A month is counted as 30 days and a year as 365. So long periods end a few days early.
- Periods that had already ended when retention dates were introduced wait for the DPO to confirm them, under Compliance, Overdue Retention.

A withdrawal on its own raises no purge request. It stops processing at once: `validate_consent` answers `false`. The purge follows when the retention period ends.

## Legal holds

A hold keeps data that must stay, for a court, an investigation or a regulator.

- The DPO places it under Compliance, Legal Holds, for a person and, if wanted, one purpose.
- It needs a reason and an end date, at most two years ahead. For a longer duty, such as 7 years of KYC records, place a new hold before each one ends.
- Purge requests it covers, old and new, show `LEGAL_HOLD_APPLIED`. Your App does not receive them to act on.
- When the hold ends or the DPO releases it, they become `PURGE_INITIATED` again.

Your App can also say it must keep data for a legal duty of its own. That is a report to the DPO, not a hold. See [Confirming Purge Status](system-integration-guide.md#9-confirming-purge-status).

## Purge requests

| Status | Meaning |
|---|---|
| `PURGE_INITIATED` | Your App must act. |
| `PURGE_IN_PROGRESS` | Your App has started. |
| `PURGE_COMPLETED` | Done. Final. |
| `PURGE_FAILED` | Your App could not do it. Try again. |
| `LEGAL_HOLD_APPLIED` | Waiting on a hold. |
| `PURGE_CANCELLED` | Do not purge. Final. |

Your App gets them by [webhook](webhook-integration-guide.md) or [polling](polling-integration-guide.md), and answers with `update_purge_status`.

To be told of slow ones, set `PURGE_COMPLETION_SLA_DAYS`. Requests not confirmed in that many days are marked Overdue, and the DPO is told.

## What the CMS clears in its own records

After an erasure, it keeps the person's ID on consent, purge and audit records, as proof. It clears free text and files that can hold their details, such as grievance descriptions, attachments and nominee details. Nothing is cleared while a legal hold is active, and open grievances and requests are cleared when they close.

## Other scheduled checks

| Check | How often |
|---|---|
| Audit chain and consent records | Daily |
| Legal holds that have ended | Every 2 minutes |
| Breach deadline for the Board | Every 2 minutes |
| Nominations starting or ending | Daily |
| Old anonymous website visitors, if a period is set | Daily |

## Evidence

Every step is in the audit log: the request, each purge request, holds and confirmations. Filter Audit by the person's ID. Issue a certificate under Legal, or export under Reports.

## Check it on a test install

1. Record consent for a test ID and check it in Audit.
2. Send an erasure request from the rights portal.
3. Under Compliance, run the check for that ID.
4. Confirm one purge request through the API, using the [quickstart](system-integration-guide.md#quickstart).
