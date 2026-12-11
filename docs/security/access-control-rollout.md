# Access control

Every operator API call (`/api/v1/admin/...`) passes through one check, `framework/AccessControl.java`:

1. Permission. The operator's role must allow the function. `util/AccessMap.java` lists what each function needs. The `roles` table and `util/RolePermissions.java` say what each role holds.
2. Tenant. A DPO, OPERATOR or AUDITOR acts only on their own fiduciary.
   - A different `fiduciary_id` in the request body is replaced with theirs.
   - A missing one is filled in.
   - An account with no fiduciary is refused.
   - ADMIN covers the whole platform and is never bound to one fiduciary.

Both checks are always on. A refusal returns 403. A body `fiduciary_id` is rewritten. An internal error in the check refuses the request. No setting turns this off.

## Upgrading

1. Apply `db/20_roles.sql`. At startup the log says `Access control: ENFORCED ...`.
2. Before go-live, try every role (ADMIN, DPO, OPERATOR, AUDITOR) through its screens in staging.
3. Refusals go to stderr and to the audit log as `ACCESS_DENIED`, with the reason, the role, `service.function` and the operator's fiduciary. Each person and case is logged at most once a minute. Filter the console's audit page by `ACCESS_DENIED`.
4. For each refusal, decide which is wrong:
   - the map or the role: fix `AccessMap` or `roles`;
   - the caller: nothing to change.

   If users are refused something they should be able to do, the map has a bug.

## Good to know

* A function that is not in the map is refused (logged as `DENY_UNMAPPED`). A unit test fails the build if a service gains a function that the map lacks.
* `AUDITOR` reads everything and changes nothing. It has no API keys and no admin metrics. An ADMIN adds an Auditor in CMS Users and binds it to one fiduciary. The DPO console shows the Auditor a read-only notice and hides the controls that would change something; the server refuses those changes in any case.
* `ADMIN` is always `*` in code. Editing the `roles` table cannot lock the administrator out.
* Role changes in the table take effect within 60 seconds.
* Services still do their own checks, such as "own fiduciary" or "assigned to me". These stay as a second layer.
* Ownership checks on requests that name a record by its ID are always on. See `by-id-audit.md`.
* Client API calls (API key or principal token) get the same tenant rule as operators. A foreign `fiduciary_id` in the body is replaced by the credential's own.

## Built-in roles left as open as before (review these)

These match what the services allowed before this change, so that no screens broke. Tightening any of them is a one-line edit in `RolePermissions` and `db/20_roles.sql`.

* OPERATOR can read its own fiduciary's audit logs (`audit:read`) and certificates (`certificates:read`).
* OPERATOR can list and view its own fiduciary's operator accounts (`users:read`).
* OPERATOR and AUDITOR can call the self-service functions (`update_user`, `generate_recovery_key`, `list_notifications`, `mark_notification_read`). The service limits these to the caller's own account.

## MFA enrolment (authenticator app)

* Who must enrol. With `TSI_DPDP_CMS_ENV=production`, or `MFA_ENFORCE=true`, every ADMIN, DPO and AUDITOR must enrol at their next login. Otherwise each operator chooses (the `mfa_enabled` flag). An operator who has it on is always asked for a code.
* Enrolling. The login page shows a QR code to scan with any authenticator app. The secret key is shown underneath for typing in ("Can't scan? Enter this key manually"). If the QR library cannot load, for example with no internet, only the key is shown.
* Name in the app. The account shows under your brand, from `BRAND_NAME` (default "TSI DPDP CMS"), so staff recognise it.
* First run. On a fresh install with no administrator, the login page goes to the setup screen instead.
