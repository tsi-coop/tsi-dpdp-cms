# Tests

How testing is organised:

- [`regression-test-cases.md`](regression-test-cases.md) lists what must be tested: every capability, including the screens and operations, with its last checked result.
- JUnit (`mvn clean test`) is the automated part. A regression case that can be automated names its JUnit class in an `Automated:` line, so the two stay linked.
- There is no hosted CI. Before a release, run the suite yourself four times: in the default mode, with `MFA_ENFORCE=true`, without a database, and as `tsi_app`. Then update the "Last Verified" lines.
- The `tsi_app` run checks the suite under row-level security (`db/47`). Create the account with `scripts/app-account.sql`, then set `POSTGRES_USER` and `POSTGRES_PASSWD` to it. Tests that change the schema are skipped. Use a fresh database, not one an earlier run has filled.
- A test that starts its own thread must set the scope in it (`OrgScope.all()`), or the thread sees no rows as `tsi_app`.

| Test | What it covers |
|---|---|
| [Regression test cases](regression-test-cases.md) | The coverage specification: every capability (consoles, rights portal, client and public API, webhooks, purge lifecycle, v0.6 additions) with its last verified result. |
| [Load test (JMeter)](#load-test-consent-lifecycle) | Consent lifecycle against the client API. |
| [Unit and DB tests (JUnit)](#unit-and-database-tests-junit) | Internal behaviour JMeter cannot reach: policy cache, audit hash chain, database triggers and locks. |
| [Production setup rehearsal](#production-setup-rehearsal) | The Docker steps of the [Production Deployment Guide](../docs/guides/production-deployment-guide.md), run locally. |

## Load Test: Consent Lifecycle

Runnable [Apache JMeter](https://jmeter.apache.org/) load test against the
TSI DPDP CMS client API, covering the consent lifecycle: notice/policy
retrieval, consent capture, processing validation, rights/dashboard reads,
withdrawal/erasure, grievances, purge polling, and the full guardian OTP
login round trip.

The method, the endpoints, how to size the load, and how to read the report are in [`load-testing-plan.md`](load-testing-plan.md). Read that first. This file is only the quick start.

## Prerequisites

- [Apache JMeter](https://jmeter.apache.org/download_jmeter.cgi) installed
  (needs only a JRE; unpack the binary distribution, no root/install
  required). Validated against JMeter 5.6.3.
- A running TSI DPDP CMS instance: local Docker Compose or a dedicated
  staging environment only. Never production, and never real fiduciary data.
- A throwaway test Fiduciary, App, and API key, and an active published
  policy on that Fiduciary. If you don't have these yet, see "Set up test
  credentials" below.

## Set up test credentials

If you already have a test Fiduciary/App/API key and an active policy,
skip to "Configure" below. Otherwise, using the Admin Console
(`/console/admin/`, login with your master admin credentials from initial
System Setup):

1. Fiduciaries (`fiduciaries.html`): create a throwaway test
   Fiduciary, or reuse one already clearly marked as test/eval data. Note
   its UUID from the list; that's `fiduciary.id`.
2. Apps (`apps.html`): create a test App under that Fiduciary.
3. API Keys (`apikeys.html`): generate a key for that App with
   READ, WRITE, and PURGE scopes (this plan exercises all three). The
   raw secret is shown once, at creation, so copy both the key (a
   UUID) and secret into `load-test.properties` immediately (`api.key`,
   `api.secret`); it can't be retrieved again afterward.
4. Policy: if the Fiduciary doesn't have an active published policy
   yet, publish one via the DPO Console (see the
   [Implementation Guide](../docs/guides/implementation-guide.md) for the
   full ROPA/policy-authoring workflow, or the root
   [README's Fiduciary Provisioning step](../README.md#post-installation-steps)
   for a video walkthrough). Once published, note the policy's `id`
   (`policy.id`) and one purpose's `id` from its `data_processing_purposes`
   array (`purpose.id`), visible in the policy JSON returned by
   `get_active_policy`, or in the DPO Console's policy editor.
5. OTP mode: leave the App's Rights Management config on the default
   Dummy OTP delivery mode (DPO Console → Settings) so stage 8's full
   login round trip works out of the box; see "OTP login round trip"
   below. From v0.5.4 the server refuses Dummy OTP logins when
   `TSI_DPDP_CMS_ENV=production`, so run this suite against a `local` /
   non-production instance (never against production).

With those five values in hand, edit `load-test.properties` (see
"Configure" below), then come back here for the last setup step.

## Seed a test principal

`validate_consent`, `get_active_consent`, and `submit_grievance` default to
a fixed `user_id` (`existing.user.id` in the properties file) so they
exercise a real, always-present consent record rather than a fresh "not
found" one every run. Before your first real load run, seed it once:

```bash
curl -s -X POST http://localhost:8080/api/v1/client/consent \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <your test App's API key>" \
  -H "X-API-Secret: <your test App's API secret>" \
  -d '{
    "_func": "record_consent",
    "user_id": "loadtest_seed_user",
    "policy_id": "<your policy_id>",
    "data_point_consents": [{
      "data_point_id": "<your purpose_id>",
      "consent_granted": true,
      "purpose_agreed_to": "<your purpose_id>",
      "timestamp_updated": "2026-01-01T00:00:00Z"
    }]
  }'
```

This returns HTTP 201 on success. Change `existing.user.id` in
`load-test.properties` if you use a different seed user ID.

## Configure

Edit [`load-test.properties`](load-test.properties):

- `base.url`, `api.key`, `api.secret`, `fiduciary.id`: your test instance
  and test App's credentials.
- `policy.id`, `purpose.id`: from that Fiduciary's published policy.
- `existing.user.id`: the seeded principal above (default:
  `loadtest_seed_user`).
- `dummy.otp`: the fixed OTP value accepted when a Fiduciary's OTP
  delivery mode is `DUMMY_OTP` (see "OTP login round trip" below).
  Default `1234`, matching the source's current hardcoded placeholder;
  only change this if that ever changes.
- One `<stage>.threads` / `<stage>.loops` pair per lifecycle stage:
  concurrency and request count. `threads × loops` = total requests for
  that stage. There's no properties-driven on/off switch per stage; to
  skip one entirely, open the plan in the JMeter GUI and disable its
  Thread Group (right-click → Disable), or set its `loops` very low as a
  lightweight workaround from the properties file alone.

See the plan doc's "Refining concurrency and number of requests" section
before picking numbers. Defaults in `load-test.properties` are a
reasonable load-test starting point, not a fixed prescription.

## OTP login round trip

Unlike a typical black-box load test, this one can exercise the full
`request_principal_otp` → `principal_login` flow, not just OTP issuance.
That's only possible because of a fixed test-mode OTP: when a Fiduciary's
Rights Management App is configured with OTP Delivery Mode = Dummy OTP
(DPO Console → Settings → Rights Management App config; this is also the
default for a newly created Fiduciary), the server accepts a fixed OTP
value (currently `1234`, see `PLACEHOLDER_OTP` in
`src/org/tsicoop/dpdpcms/service/v1/Principal.java`) instead of dispatching
a real one. Thread Group 8 in the test plan uses exactly that: it requests
an OTP and immediately logs in with `dummy.otp`, in the same iteration, for
a freshly generated `user_id` each time.

If your test Fiduciary's OTP mode has been switched to `EMAIL_OTP` or
`MOBILE_OTP`, this scenario will fail at the `principal_login` step (the
fixed OTP won't be accepted); switch it back to Dummy OTP in DPO Console
Settings for load testing, or disable Thread Group 8.

## Run

Non-GUI mode (recommended for an actual load run):

```bash
cd tests
jmeter -n -t consent-lifecycle-test.jmx -q load-test.properties \
  -l results.jtl -e -o report/
```

- `-q load-test.properties` loads your concurrency/request-count/config
  values.
- `-l results.jtl` writes every sample.
- `-e -o report/` generates the full HTML Dashboard Report (throughput,
  error %, latency graphs and percentiles) into `report/` after the run.
  Open `report/index.html` in a browser.

Override any single property from the command line without editing the
file:

```bash
jmeter -n -t consent-lifecycle-test.jmx -q load-test.properties \
  -Jvalidate_consent.threads=50 -Jvalidate_consent.loops=200 \
  -l results.jtl -e -o report/
```

GUI mode (for building/debugging the plan itself, not for a real load
run; JMeter's own docs warn against generating load from the GUI):

```bash
jmeter -t consent-lifecycle-test.jmx
```

## Output

- Live one-line-per-batch summary during a non-GUI run (requests,
  throughput, errors, avg/min/max latency).
- `results.jtl`: every sample, for custom analysis or diffing between
  runs.
- `report/index.html`: the full HTML Dashboard: throughput over time,
  error % by request, response time percentiles (p50/p90/p95/p99) per
  stage.

`results.jtl` and `report/` are run output, not meant to be committed
(gitignored).

## Known limitations

- No spike-test scenario (sudden burst) is implemented yet; see the plan
  doc for how to extend Thread Group scheduling for that.
- Thread Groups have no built-in per-run enable/disable toggle from the
  properties file; use the JMeter GUI's enable/disable checkbox per Thread
  Group, or set the loop count very low as a lightweight workaround.

## Test results against a local Docker instance (2026-09-27)

Three runs so far, in increasing order of concurrency, all against
`tsi_dpdp_cms_server` + `tsi_dpdp_cms_db`, using the "Varam" test
Fiduciary/App. Each run's connection-pool numbers come from
`pg_stat_activity`, not JMeter; JMeter only sees client-side latency/
errors, so the pool state was checked directly in Postgres before,
during, and after each run.

### 1. Smoke test (1 thread / 1 loop per stage, 10 requests)

- 10/10 requests succeeded, 0 errors, across three consecutive runs.
- No connection leak. Baseline was 5 idle DB connections (matches
  `PoolDB.java`'s `minimumIdle=5`). The pool grew to 8 idle after the
  first run (expected: 8 Thread Groups running concurrently, well under
  the `maximumPoolSize=15` cap) and held steady at exactly 8 across two
  more back-to-back runs, all connections cleanly idle, none stuck
  active or idle in transaction.

### 2. Load test (default `load-test.properties`, 6,960 requests)

Full default profile: all 8 stages running concurrently (63 total
threads), matching the properties file shipped in this repo.

| Stage | Requests | Errors | p50 | p90 | p95 | p99 | Max |
|---|---|---|---|---|---|---|---|
| `get_active_policy` | 1000 | 0 | 2.4s | 6.0s | 8.0s | 11.9s | 20.5s |
| `record_consent` | 200 | 0 | 6.9s | 14.7s | 16.8s | 27.5s | 28.4s |
| `validate_consent` | 5000 | 0 | 3.6s | 7.1s | 8.8s | 13.4s | 28.0s |
| `get_active_consent` | 200 | 0 | 5.6s | 11.7s | 14.9s | 22.0s | 22.8s |
| `record_consent` (seed) | 100 | 0 | 6.4s | 13.2s | 18.4s | 26.0s | 26.0s |
| `withdraw_consent` | 100 | 0 | 10.9s | 17.0s | 19.4s | 28.6s | 28.6s |
| `submit_grievance` | 100 | 0 | 7.6s | 14.5s | 16.8s | 19.9s | 19.9s |
| `list_purge_requests` | 60 | 0 | 5.5s | 10.0s | 10.4s | 12.1s | 12.1s |
| `request_principal_otp` | 100 | 0 | 3.4s | 7.1s | 7.9s | 13.8s | 13.8s |
| `principal_login` | 100 | 0 | 4.5s | 8.9s | 9.9s | 13.0s | 13.0s |

- 0 errors across all 6,960 requests. Wall-clock time: 14m32s
  (~8.0 req/s overall).
- Latency is high across every stage, not just `validate_consent`.
  That's expected here, not a bug: this profile runs all 8 stages'
  threads at once (63 total) against a pool sized for 15 concurrent DB
  connections, so every stage queues for a connection behind every other
  stage. This is what pushing total concurrency to ~4x the pool size
  looks like; see "Sizing concurrency" in `load-testing-plan.md`.
- No connection leak. Pool grew to its ceiling (15 idle, matching
  `maximumPoolSize=15`) during the run and settled cleanly back to 15
  idle immediately after, zero active or idle-in-transaction connections
  left over.

### 3. Stress test (`validate_consent` isolated, 60 threads × 50 loops)

Every other stage set to 1 request (to isolate the hot path), against a
15-connection pool, so 60 threads is 4x oversubscribed by design.

- 3,000 requests, 1 error (0.033%). p50 7.9s, p90 16.0s, p95 19.2s,
  p99 25.0s, max 41.9s.
- The one failure: an HTTP 500 at exactly 30,045ms elapsed, matching
  `PoolDB.java`'s `connectionTimeout=30000` (30s) almost exactly. Strongly
  consistent with that request waiting the full connection-acquisition
  timeout and failing.
- No connection leak. Pool settled to 13 idle after the run, all
  cleanly idle, including after the one request that hit the timeout;
  HikariCP released that connection correctly rather than holding it.

### Reading these together

No leaks in any of the three runs, at any concurrency tried so far. The
load test shows the app degrades in *latency*, not correctness, once
total concurrency crosses the connection-pool ceiling; the stress test
found the actual failure edge (the 30-second connection-acquisition
timeout) at 4x oversubscription on the single hottest endpoint.
Treat `maximumPoolSize=15` as the next thing to tune.

### Key takeaways

- The runs cover the whole consent lifecycle: notice, consent, checks, withdrawal, grievances, and the full OTP login. Not just one endpoint.
- No errors in the 6,960 requests of the 8-stage load test.
- The connection pool was checked in PostgreSQL itself (`pg_stat_activity`), not guessed from the app's answers. No run leaked a connection, including the one with a failure.
- Under overload the app slows down; it does not crash. The one failure (stress test, 4 times too many threads) was a single HTTP 500 that matches the 30-second wait for a connection. There was no crash, hang or damaged state. Every other request at that load succeeded, just more slowly.

The limits of this conclusion. All three runs were on one local Docker instance on one machine. They were not on production hardware or networks, or with real traffic. "No leaks" and "slows down, does not crash" hold for the loads tried here. Tune `maximumPoolSize=15` to suit your own load.

## Widget Browser Walk-through

`widget-browser-walkthrough.mjs` drives headless Chrome (Node 22+, no packages) through the hosted widget on
[`examples/integration/website-widget`](../examples/integration/website-widget/) against a running test instance:
first visit, keyboard only, withdrawal, an unreachable and a slow CMS, the 24-hour rule, languages, new policy
versions, refusals and the Content Security Policy. The variables and the App set-up it expects are at the top of the
file; parts whose inputs are missing are skipped.

```bash
CMS_URL=http://localhost:8080 SITE_URL=http://localhost:3555 APP_ID=<uuid> node tests/widget-browser-walkthrough.mjs
```

## Console Widget Walk-through

`console-widget-walkthrough.mjs` takes a new website from App creation to a working snippet, using only the console screens, in headless Chrome:

1. The Admin creates and edits the App.
2. The DPO goes through the setup steps: notice, website details and the web team questionnaire, languages, retention.
3. The DPO previews (and the test checks that nothing is recorded), saves, activates and deactivates.
4. The DPO sets up the Google tags mapping, and switches the website between the widget and its own banner from the first screen (Apps -> Manage).
5. The example site is started with the new App.
6. The DPO and Operator dashboards are checked.

The variables and test data it expects are at the top of the file.

## Google Consent Mode Walk-through

`google-consent-mode-walkthrough.mjs` checks what the widget's Google adapter puts in the `dataLayer`. It runs in headless Chrome against a running test instance. It covers:

- the Consent Mode default, before anything else;
- the update after Accept all, a return visit, a withdrawal, and Essential only;
- the Tag Manager template's way in (`?app_id=` on the script address);
- a CMS that cannot be reached, an integration that is switched off, and a page with no adapter.

It serves its own three pages on the port of `SITE_URL`. That address must be listed for a website App with an active widget, and a live `online_visitor` policy with two purposes based on consent. It sets the mapping through `PSQL`.

Variables: `CMS_URL`, `SITE_URL`, `APP_ID`, `PSQL` (and `CHROME`).

With the optional `GTM_CONTAINER_ID` (a free container will do), it also loads that real container behind the adapter. It then asks Google's own tag code which Consent Mode state it holds, before a choice and after Accept all. This needs the internet. What the container's tags do is set in Tag Manager, and is not tested here.

## Widget API Refusals

`widget-api-refusals.sh` checks, with `curl` against a running test instance, what the public widget API must
refuse: wrong address, inactive widget or App, other functions, bad or foreign tokens, visitor tokens on other paths,
choices it may not take, and requests over the limits. It needs a website App with an activated widget; the variables
are listed at the top of the script, and a check whose inputs are missing is reported as skipped.

```bash
CMS_URL=http://localhost:8080 APP_ID=<uuid> ORIGIN=https://www.example.com PURPOSE=<id> POLICY_VERSION=1.0 tests/widget-api-refusals.sh
```

## Production setup rehearsal

`prod-setup-test.sh` follows the Docker steps of the [Production Deployment Guide](../docs/guides/production-deployment-guide.md) on one machine, so you can check the guide (and your Docker host) before touching a real server. It works in a throwaway copy of the repo, with its own container names, throwaway secrets and host port 18080 (15432 for the bundled database). Your real `.env`, volumes and containers are not touched.

```bash
mvn package                          # the Dockerfile copies target/tsi_dpdp_cms.war
tests/prod-setup-test.sh             # both modes
tests/prod-setup-test.sh bundled     # Database in Docker only
tests/prod-setup-test.sh external    # Database on a different server only
tests/prod-setup-test.sh both --keep # leave containers and the scratch folder for inspection
```

Needs `docker compose`, `openssl`, `curl` and `tar`. The exit code is the number of failed checks.

| Mode | What it does |
|---|---|
| `bundled` | Production `.env`, keystore, database certificate and override file, then starts the stack. |
| `external` | Starts a second Postgres (SSL on, no published port) on its own Docker network as the "remote server", creates the user and database, loads the `db/` schema, then starts the app against it with the bundled database switched off. |

Checks per mode: `.env` has no placeholders; the app runs as the `jetty` user (uid 999); the log says `Service started in production environment`; database SSL is on; the database port is bound to `127.0.0.1` only (bundled) or not published at all (external); the console answers 200.

Not covered: HTTPS and logins (there is no TLS proxy), `pg_hba.conf` address restrictions (everything is on local networks), and the Binary install.


## Unit and Database Tests (JUnit)

JUnit 5 tests in [`java/`](java/), run by Maven (`testSourceDirectory` in `pom.xml`):

```bash
mvn test
```

- Pure unit tests (`PolicyCacheTest`, `AuditChainTest`) need nothing else.
- `lifecycle-reconsent-check.sh` is a quick end-to-end check over HTTP of the consent lifecycle with re-consent (give, validate,
  a changed version goes live, `reconsent_needed`, answer again, withdraw, erase, and the compliance run that raises the
  purge requests). It needs a TEST instance, an App key with
  READ, WRITE and PURGE scopes, an ACTIVE policy and `psql` access to the instance's database; it takes about three minutes
  (it waits for the 30 s policy cache and for the scheduler, which polls every 2 minutes). The header of the script lists the settings.
- `AuditLedgerDbTest` and `OperatorMfaDbTest` need Postgres with `db/*.sql` applied and are skipped
  unless these are set: `POSTGRES_HOST` (e.g. `jdbc:postgresql://localhost:5432`), `POSTGRES_DB`,
  `POSTGRES_USER`, `POSTGRES_PASSWD`, `TSI_DPDP_CMS_ENV=local`, `TSI_LOOKUP_SALT`, and
  `DB_ENCRYPTION_KEY` (must equal the database's `app.enc_key`). Use a throwaway database:
  `audit_logs` is append-only, so the rows the tests write cannot be deleted.
- `AccessControlDbTest` covers the access check; `mvn test -Dtest=AccessControlDbTest`.
- `ByIdOwnershipDbTest` is a set of cross-tenant attack scenarios (fiduciary A's credentials against B's records).
  It also needs the database variables above. Run it in both modes like `AccessControlDbTest`.
- `ConsentCaptureDbTest` (consent evidence, single-purpose consent, history chain, minors, `link_user`) and
  `GrievanceDbTest` (reference number, channel, auto-assignment, resolution summary, attachments, feedback) need
  the same database variables.
- `RetentionDbTest` (retention dates, concurrent saves, `db/30` backfill) needs the same database variables and
  `db/30`. It moves the `retention_baseline` date, so use a throwaway database.
- `AppLinksDbTest` (App types and links, what a linked App may read and record, reused IDs, purge routing, bulk
  close) needs the same database variables and `db/31`. It moves the `retention_baseline` date.
- `PolicyAdditionsDbTest` (legal basis types and s.7 clauses, the `LEGAL_BASIS_CHANGED` audit event and the RoPA's clause
  and justification, "ask everyone again" through activation, what `get_active_consent` says needs an answer, non-consent
  purposes in `validate_consent` and the wallet) needs the same database variables, `db/32` and `db/38`.
- `EarlierConsentsDbTest` (loading consents given before the Act) needs the same database variables.
- `BreachMessageDbTest` (what affected people are told and the Board report, needs `db/48`) and `ViewLogDbTest` (viewing is logged) need the same database variables.
- `LifecycleSanityDbTest` runs one principal through the whole life of the Apna Mart sample policy, with the same calls the console and an App make: upload, review, RoPA approval, going live, App link, consent (including the child and s.7 refusals), checks, withdrawal, erasure, and the purge requests the DPO sees. It then takes a person with a lawful guardian from declared to verified to ended. It needs the same database variables and `db/38` to `db/40`. Run it after every change.
- `ExamplePoliciesTest` checks that every policy under `examples/policy` passes the checks a new version meets on upload,
  with no warnings. It needs no database. `ChildRestrictionTest` covers the `child_restricted` rules, `NoticeRoutesTest` the withdrawal route, Board statement and DPO contact, `DpoContactTest` the contact given in replies, and
  `ConsentCaptureDbTest` the refusals for a child (it needs `db/39`, like every test that derives a RoPA).
- `WidgetDbTest` (widget set-up and activation, what the public widget API takes and refuses, withdrawals, retries,
  concurrent saves, limits, children,
  anonymous visitor retention, the preview and dashboard counts) needs the same database variables
  and `db/35`.
- `PersonaDbTest` (persona list, one active policy per persona, `link_user` across policies) needs the same database
  variables, `db/29` and `db/35`.
- `NominationsDbTest` (s.14 nominations) and `PurposeLifecycleDbTest` (closing a purpose, the closed-grant refusal, purge action,
  withdrawal implications) need the same database variables.
- `PurgeAndHoldsDbTest` (purge confirmation rules, API-key erasure, legal holds, sweeps, SLA flag) and `BreachBoardDbTest`
  (Board intimation) need the same database variables. `ErasureTargetsTest` and the other unit tests need none.
- `RightsDbTest` covers access and correction requests (submit, privacy, lifecycle, data map, assignment, overdue).
- `OperatorMfaDbTest` covers MFA in both modes. Run it twice: normally (MFA optional), then with
  `MFA_ENFORCE=true mvn test -Dtest=OperatorMfaDbTest` (ADMIN and DPO forced to enrol).
