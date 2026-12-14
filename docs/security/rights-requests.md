# Access and correction requests (v0.6, part A of "Data Principal rights")

Migration `db/23_rights_requests.sql`. New service `Rights` (`/api/v1/rights`).

## What it is

* Access (s.11) and correction (s.12) are rights to be fulfilled. So they live in `rights_requests`, not in `grievances`. A grievance is a complaint, for example "my access request was ignored".
* The CMS tracks the request, its deadline, who handles it and the outcome. It holds no personal data values.
  - For access, the CMS drafts a summary of each purpose, its legal basis, the person's choice, the kinds of data, retention and recipients (s.11(1)). The DPO checks it and puts it in the outcome note, which the person reads in My Rights. A copy of the data itself still goes through the organisation's own secure channel.
  - A correction is described in words, and the DPO tells the affected apps.
  - Nothing is sent to apps.
* Each request gets a reference, `RR-<year>-<6 digits>`, and goes to the fiduciary's DPO.
* Statuses move one way: `NEW -> IN_PROGRESS -> FULFILLED | REJECTED`. The last two are final. Closing needs an outcome note of at least 10 characters.

## Deadlines are not assumed

`ACCESS_SLA_DAYS` and `CORRECTION_SLA_DAYS` set the deadlines. Leave them unset until counsel confirms the timelines under the Rules. With no value, a request has no deadline and is never overdue. The portal shows "Not set".

## API

Principals and API keys use `/api/v1/client/rights`. The console uses `/api/v1/rights`.

| `_func` | Who | Notes |
|---|---|---|
| `submit_rights_request` | The principal, an API key (naming `user_id`), or a DPO or ADMIN for the principal | `type` ACCESS or CORRECTION, and `description` |
| `get_rights_request` | The principal (own only), the DPO, the assigned OPERATOR | The DPO's view includes `data_map` |
| `draft_access_summary` | The DPO, ADMIN, the assigned OPERATOR | Access requests only. Stores and sends nothing |
| `list_user_rights_requests` | The principal, an API key | A principal sees only their own |
| `list_rights_requests` | The DPO, an OPERATOR (assigned only) | Filters: `type`, `status`, `overdue` |
| `assign_rights_request` | The DPO, ADMIN | The assignee must be an active operator of the same fiduciary |
| `update_rights_request_status` | The DPO, ADMIN, the assigned OPERATOR | Forward only. Tells the principal on FULFILLED or REJECTED |

The fiduciary comes from the caller's credential, never from the request body.

The activity log cannot be erased, so the outcome note of an access request is not copied into it. Erasing the person clears the summary.

New permissions `rights:read`, `rights:write` and `rights:manage`. The DPO has `manage`, OPERATOR `write`, and AUDITOR reads through `*:read`. The migration adds them to existing databases.

## What it looks like

Rights portal (`web/rights/dashboard.html`):

* A new My Rights tab has two buttons: "Request a copy of my data" and "Request a correction". Each opens a short form. Below is a list with the reference, type, date submitted, deadline, status and outcome.
* A rejected or overdue request offers "Raise a complaint about this request". It opens the grievance form with the right category and a subject that quotes the reference.
* The old Requests & Grievances tab is now Grievances, for complaints only. It has six complaint categories; the bare "Right to Erasure", "Data Portability" and "Correction" options are gone. It shows the grievance's reference number, an optional attachment, and a feedback control once a grievance is resolved or closed.

DPO console (`web/console/dpo/rights-requests.html`, "Rights" in the menu):

* A list with type, status and overdue filters.
* A detail dialog with assignment, outcome and a read-only data map. The map shows the apps and processors that checked consent for the principal, the purposes in their latest consent, and the RoPA entries for those purposes.

## Also in this change

* Grievances of type `ERASURE_REQUEST` no longer have their own 7-day period. Every complaint has the default period.
* New notification types: `RIGHTS_REQUEST_SUBMITTED`, `ASSIGNED`, `FULFILLED` and `REJECTED`. They are in English only for now; other languages fall back to English. The first three can be edited under Settings.

## Not done yet

* An overdue count on the DPO dashboard, and a "Rights Requests" report export.
* Sending corrections to apps. This was left out of scope on purpose.
