# Consent capture and grievance handling (v0.6)

Migrations: `db/21_consent_capture.sql`, `db/22_grievance_enhancements.sql`.

## Consent evidence (`record_consent`, withdrawal, wallet)

| What | Before | Now |
|---|---|---|
| User agent | Taken from the request body | Taken from the `User-Agent` header. What the caller claims goes to `client_metadata.user_agent`. |
| Client address | The network peer, which is the proxy's address behind nginx | `ClientIp`. `X-Forwarded-For` is trusted only when the peer is in `TRUSTED_PROXY`, and is read from the right, so a client cannot choose its own recorded address. Stored pseudonymised, as before. |
| Claims by the calling system | Not kept | `client_metadata` JSONB: `user_agent`, `ip_address`, `session_id`. Kept as claimed, never trusted. |
| How it was captured | Not recorded | `capture_mechanism`: `PRINCIPAL_PORTAL` (principal token), `API_INTEGRATION` (API key), `WALLET`, `WIDGET_ANONYMOUS` (hosted widget), or `EARLIER_CONSENT` (given before the Act and loaded by the DPO, with `original_consent_date` on each purpose). |
| History | A new record each time, with no link | `supersedes_record_id` links each record to the one it replaced. Nothing is overwritten. |
| Withdrawal evidence | A placeholder address and no user agent | The real address and user agent, the capture mechanism and the link to the record it replaced. |

A deliberate difference from the plan. The plan said to set `consent_mechanism` from the login route. But that column holds the action (`CONSENT_GIVEN`, `CONSENT_WITHDRAWN`, `ERASURE_REQUEST`), and the CES engine, the exports and the rights portal read it that way. So its values were left alone, and the login route went into the new `capture_mechanism` column.

## Consent for some purposes, and minors

* Always refused (400):
  - an entry that is not an object with a `data_point_id` and a real `true` or `false`;
  - a purpose the policy does not declare;
  - a purpose named twice;
  - an empty list.
* Naming some purposes is fine. `record_consent` changes the purposes it names, and keeps the person's other choices from their active record for this policy. So one purpose can be asked about on its own, for example one added in a new version.
  - A purpose never answered is not consent. `validate_consent` says not granted.
  - The new record is complete. The old one stays in the history chain (`supersedes_record_id`).
* Kept choices show where they came from. Each has `carried_from_record_id` and `given_under_policy_version`, so the record still proves what was agreed, and under which version.
  - A kept choice keeps its original expiry. Only the purposes named in the call get a new one.
  - Choices for purposes the policy no longer has are dropped.
  - The answer reports `purposes_carried_over`.
* Minors. A child's consent is accepted before the guardian's check arrives, which can take days. But it does not count for processing until the guardian is verified (DPDP s.9).
  * Send `is_minor: true` with `record_consent` when you know the person is a child. The CMS records them as a MINOR, with verification `PENDING` (audit event `MINOR_DECLARED_GUARDIAN_PENDING`). This can only restrict. `false`, or leaving it out, changes nothing. A stored MINOR is never changed back, and `link_user` still cannot set age fields.
  * For a MINOR whose verification is not `VERIFIED`, `validate_consent` returns `consent_granted: false` with `reason: GUARDIAN_VERIFICATION_PENDING`. It is not logged as a validation, because that table records which apps processed the data.
  * `record_parent_consent` sets `VERIFIED`. From then on the same consent passes. You need not record it again.
  * A MINOR's consent without a verified `verification_log_id` is also noted as a `CONSENT_CAPTURE_WARNING`. It shows in the Guardian Consent Audit (Principals page) until the consent is recorded again with the reference.
  * Tracking, behavioural monitoring and targeted ads (DPDP s.9(3)). A child is a stored MINOR, or sent with `is_minor: true` or a `verification_log_id`. For a child:
    - a "yes" for a `child_restricted` purpose is refused with 403, and nothing is recorded (audit event `CHILD_RESTRICTED_REFUSED`);
    - `validate_consent` returns `reason: RESTRICTED_FOR_CHILD` for such a purpose, even for a "yes" recorded before the CMS knew the person was a child;
    - the wallet refuses it too. The widget takes no "yes" from a child at all.
  * What the CMS cannot know: a child your application never declares (`is_minor`) or verifies looks like an adult.
* There is no setting for any of this. `CONSENT_CAPTURE_MODE` has been removed.

Who is a minor. Only a recorded guardian check (`record_parent_consent`) marks a person as a MINOR. It also stores the guardian and `VERIFIED`.

- `link_user` no longer accepts `age_category`, `guardian_id` or `verification_status`. They are ignored, and noted as `LINK_USER_DECLARED_FIELDS_IGNORED`.
- `link_user` never overwrites a stored value. Before, a declared ADULT replaced a stored MINOR.
- `record_parent_consent` now also requires the child and the guardian to be different people.

## Grievances

* Reference number. `GRV-<year>-<6 digits>`, unique, returned on submit and shown in lists. Existing grievances were given one.
* Channel. The principal token sets `PRINCIPAL_PORTAL`; no one else can claim it. An API key may pass on `EMAIL`, `PHONE`, `IN_PERSON`, `POSTAL` or `OTHER` (default `API_INTEGRATION`). Operators default to `OPERATOR_CONSOLE`.
* Consent record link (`consent_record_id`). Optional. It must be this person's record at this fiduciary.
* Automatic assignment. A new grievance goes to the fiduciary's oldest active DPO account, and that DPO is told.
* Resolution summary. `RESOLVED` and `CLOSED` need at least 10 characters. Statuses are checked: `NEW`, `IN_PROGRESS`, `RESOLVED`, `CLOSED`, `ESCALATED`.
* Attachments (`upload_grievance_attachment`, `get_grievance_attachment`).
  - PDF, PNG, JPEG or plain text. At most 5 MB each, and 5 per grievance.
  - The bytes must match the declared type.
  - File names are cut down to safe characters.
  - They are stored in the database, with a SHA-256.
  - They can be read by the principal, the fiduciary's operators (an OPERATOR only if assigned), and the fiduciary's own API key naming the principal.
* Feedback (`submit_grievance_feedback`). Once the grievance is resolved or closed, the principal can rate it from 1 to 5, with an optional comment. Once only.
* `submit_grievance` now also checks that the grievance is filed against the caller's own fiduciary.

## Not done in this change

* The DPO console does not yet show a grievance's reference number, channel, attachments or feedback. The API returns all of them, and the rights portal shows the reference, attachments and feedback.
* Grievance attachments are not yet removed when a whole account is erased. That belongs with the erasure work.
* The wallet's withdrawal and erasure paths still record a placeholder client address. There is no request context there.
* There is no general limit on request size in `InputProcessor`, which reads the whole body. Only attachments are size-checked.
