# Erasure, retention and breach (v0.6, item 6)

Migrations `db/25_purge_and_legal_holds.sql`, `db/26_breach_board_intimation.sql` and `db/27_purge_processor_obligation.sql`.

## Purge confirmation (`update_purge_status`)

* An API key can confirm only a purge assigned to its own app (`purge_requests.app_id`), in its own fiduciary. A key cannot confirm a purge with no app. Before, any key of the fiduciary could.
* Who confirmed comes from the credential: the key's app, or the operator. It is stored as `confirmed_by`, `confirmed_by_type` and `confirmed_at`. A value in the request body is ignored.
* The processor's count (`records_affected`) is stored as `claimed_record_count`. The CMS cannot check records held in a processor's own systems, so it is a claim, and is shown as one. The plan also mentioned a count checked by the CMS. There is nothing the CMS could honestly check, so it was not invented.
* Status values are checked. `PURGE_COMPLETED` and `PURGE_CANCELLED` are final; any later change gets 409. Processors and operators may report in progress, completed or failed. Cancelling and legal holds are the DPO's decision.
* A processor that must keep the data, because of a legal duty of its own such as tax records, can say so. It sends `LEGAL_HOLD_APPLIED` with `details` of at least 10 characters. This is a report:
  - it is recorded (`processor_obligation_at`, `_note`, `_by`, and the audit event `PURGE_PROCESSOR_LEGAL_OBLIGATION`);
  - the DPO is told, and Compliance shows "Processor: legal obligation" with the text;
  - it does not change the purge's status or pause it, and the CMS has not checked it;
  - the DPO decides: place a time-bound legal hold (below) if it is right, or follow it up with the processor;
  - the principal is not told automatically.
* The plan said only an operator may confirm a whole-account erasure (purpose `ALL`). That does not apply here. This CMS raises one purge per purpose and app; there is no `ALL` purge.

## Erasure through an API key

`erasure_request` from an integration now needs an existing consent record for that person (404 otherwise). So a key cannot create erasure records and purge requests for anyone it can name.

## Purge completion deadline

`PURGE_COMPLETION_SLA_DAYS`, from 1 to 365. It is unset by default, so nothing is flagged.

When it is set, a daily job flags purges still not confirmed after that many days. It records `sla_flagged_at` and the audit event `PURGE_SLA_BREACHED`, sends one notice per fiduciary to its DPO, and shows an "Overdue" tag in Compliance. A purge under legal hold is not late.

## Legal holds

`place_legal_hold`, `list_legal_holds` and `release_legal_hold`, for a DPO or ADMIN, with the permission `purges:manage`.

* A hold always has an end date, at most 730 days away, and a written reason. A case reference and a single purpose are optional.
* Placing a hold puts the person's open purges on `LEGAL_HOLD_APPLIED`.
* A purge that falls due while a hold covers it is recorded but not sent to the processor. The person gets the existing "on legal hold" notice.
* Every few minutes, a sweep ends holds whose date has passed, and resumes the purges they held back. The processor is told, and it is audited.
* A purge put on hold by hand, with no hold record, is never resumed automatically. Another active hold keeps a purge held.

## Breach: telling the people

`report_breach` needs `location`, `consequences` and `risk_measures` as well as the description and `actionable_steps` (`db/48_breach_details.sql`). With `dry_run` it returns the message and records nothing. Each affected person's notification carries the template followed by what happened, when it was noticed, the effects, the measures, the safety steps and the contact from the notice. It is saved on the notification, so webhooks, polling and the Notification Log all show what was sent.

## Breach: telling the Board

* Every new breach is tracked for the Data Protection Board from the moment it is reported. `board_notification_deadline` is the detection time plus the fiduciary's breach window: 72 hours by default, and it can only be shortened. Older breaches stay "not tracked".
* `record_board_intimation`, for a DPO or ADMIN, once only, records when the Board was told and the Board's reference. The time cannot be in the future or before detection. The breach page has a button for it, and the PDF report shows it.
* `update_breach_details`, for a DPO or ADMIN, fills in or corrects the description, location, effects, measures, cause, findings on who caused it and prevention. The change is audited. Messages already sent do not change. The reports print each of these, or "Not yet recorded".
* Each breach has two PDFs (`download_breach_report`, `report_type`):
  - the Information report (`INFORMATION`, the default): fiduciary, incident ID, severity, status, detection and report times, description, affected purpose and policy, and extent;
  - the Action report (`ACTION`): the deadline for telling people, the Board intimation, how many people were told, the steps to take, and resolution notes.

  The Information report can be downloaded at any status, so a report can reach the Board within 72 hours while the incident is still open. An open breach is marked "INTERIM REPORT". Any other `report_type` gets 400. The reports are offered in the breach list (as icons, once the incident is contained or resolved), in the incident dialog, and next to the Board intimation record.
* A sweep alerts the DPO once when the deadline is less than 12 hours away, and once when it has been missed. These write the audit events `BREACH_BOARD_DEADLINE_DUE` and `_MISSED`, and send a notice. The DPO dashboard shows two clocks per breach: one for telling people, one for telling the Board.

## Other fixes

* Date-only expiry. A `consent_expiry` of `2027-01-31` no longer causes an error in consent checks or the retention engine. A date ends the consent at the start of the next day (UTC). A value that cannot be read counts as expired, never as valid forever. A purpose with no expiry no longer takes the previous purpose's expiry.
* `ERASURE_TARGETS`. `ErasureTargets` lists every column that holds a person's identity, and what is meant to happen to it on erasure. `ErasureTargetsTest` fails if a migration adds such a column without listing it. It runs nothing. Whether the CMS erases or pseudonymises its own copy at all is a legal decision for your counsel: proof of consent and of the erasure, weighed against the right to erasure.

## Not done

* Managing retention policies with a 7-year floor. Dropped in v0.7: the 7-year period applies to Consent Managers, not Data Fiduciaries. See [LOG_RETENTION.md](LOG_RETENTION.md).
* Erasing or pseudonymising the CMS's own copy. Decided in v0.7: the opaque ID stays as proof, and free text and files about the person, including the summaries given on access requests, are cleared (`ErasureScrub`). Replacing the ID with a random token is not planned.
* Requiring a written reason when an operator withdraws or erases for a person. Listed separately in the plan.
* The texts for the new alerts are in English only.

## Review fixes (from the code review of the first v0.6 commit)

* MFA and audit. AUDITOR must now enrol in MFA when it is enforced, because it reads the audit trail. The audit MFA gate applies only to roles that can enrol, so an OPERATOR, who is never asked, is not locked out of the console.
* Login rate limit. A correct password followed by the MFA step no longer counts as a failed attempt.
* Sturdier audit. Audit fields are cleaned and trimmed before queueing. A batch that fails is retried one entry at a time, so one bad entry can no longer block every login. A failed login is queued instead of written straight away.
* Notification texts. A fiduciary with no stored template now gets the built-in text, not a blank notice.
* Secret guard. An unedited placeholder (`<<...>>`, `change-me`, ...) is refused. A short `DB_ENCRYPTION_KEY` or `TSI_LOOKUP_SALT` only warns, because they cannot be changed without re-encrypting data. A short `JWT_SECRET` still stops the start.
* Audit chain check. A result from the last 5 minutes is reused instead of walking every audit row again. The daily run has its own thread.
* Access refusals are reported per person, not once per kind of refusal.
* Old sessions. Tokens from the previous release are accepted for at most the new session lifetime, and not at all once MFA is enforced.
* Policy cache. Entries expire after 30 seconds (`POLICY_CACHE_TTL_SECONDS`), so a change made on another instance is seen quickly.
