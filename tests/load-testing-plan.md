# Load Testing Plan: Consent Lifecycle

Purpose: a repeatable way to measure throughput, error rate and latency across the real stages of the consent lifecycle. It also checks that rate limits hold under load, not just for a single request.

The plan also works as a general check that the system is ready for production, apart from any one fix.

Where to run it: local Docker Compose, or a dedicated staging instance. Never production, and never against real fiduciary data. Create a throwaway test Fiduciary and App, with its own API key and secret, before you run any of this.

---

## 1. Endpoints covered, mapped to the actual consent lifecycle

Taken from `docs/guides/system-integration-guide.md` and the service code:

| Stage | `_func` | Endpoint | Scope | Notes |
|---|---|---|---|---|
| 1. Notice / Policy retrieval | `get_active_policy` | `POST /api/v1/client/policy` | READ | Called every time a notice is shown. High frequency. |
| 2. Consent capture | `record_consent` | `POST /api/v1/client/consent` | WRITE | One write per grant or update. |
| 3. Processing validation | `validate_consent` | `POST /api/v1/client/consent` | READ | The busiest path. Every connected App calls it before every processing action, not just once at collection. |
| 4. Rights / dashboard | `get_active_consent` | `POST /api/v1/client/consent` | READ | Dashboard reads for the person. |
| 5. Withdrawal / erasure | `record_consent` (seed), `withdraw_consent` | `POST /api/v1/client/consent` | WRITE | Records a fresh consent, then withdraws it, so the withdrawal always has a real record to act on. |
| 6. Grievances | `submit_grievance` | `POST /api/v1/client/grievance` | WRITE | Returns HTTP 201 on success, not 200 (see `Grievance.java`). |
| 7. Purge lifecycle (async) | `list_purge_requests` | `POST /api/v1/client/compliance` | PURGE | Driven by batches. Polling is a steady background load. |
| 8. Guardian/OTP login (Section 9) | `request_principal_otp`, `principal_login` | `POST /api/v1/public/principal` | None | Neither call needs an API key or secret. This was confirmed in `Principal.java`, and by running the plan against a live instance: `/client/principal` returns 403 for these functions, and `/public/principal` is the right path (`InterceptingFilter.PUBLIC_ALLOWED_FUNCS`). The rate-limit gap was about this pair, so load-testing it checks that fix directly. |

The fixed OTP behind stage 8. When a Fiduciary's Rights Management App has OTP Delivery Mode set to Dummy OTP (DPO Console → Settings), the server accepts a fixed value instead of sending a real OTP. This is the default for a new Fiduciary. The value is `1234`, set as `PLACEHOLDER_OTP` in `src/org/tsicoop/dpdpcms/service/v1/Principal.java`. Because it is fixed and known, the plan can run the full `request_principal_otp` → `principal_login` flow, not just the request. A real OTP would rule that out for automated testing.

If your test Fiduciary's OTP mode is `EMAIL_OTP` or `MOBILE_OTP`, stage 8 fails at `principal_login`, because the fixed OTP is not accepted. Switch it back to Dummy OTP for load testing, or turn that stage off.

Left out: `POST /api/v1/bootstrap/setup`. It is a one-time setup step (see `docs/security-fixes/2.md`), not something to repeat.

---

## 2. Tooling

Apache JMeter (Apache-2.0), the same license as this project.

What JMeter gives this plan:
- Concurrency and request count per stage, set in a `.properties` file or with `-J` options on the command line. No code changes are needed to change the load (see §4).
- Throughput, error rate and latency percentiles (p50/p90/p95/p99), in the built-in HTML Dashboard Report (`-e -o report/` on the command line). Every single sample is also written to a `.jtl` file for your own analysis.
- It runs from the downloaded binary. It needs only a JRE, with no root and no install.

To install: download the binary `.tgz` or `.zip` from [jmeter.apache.org](https://jmeter.apache.org/download_jmeter.cgi), unpack it, and run `bin/jmeter`. This plan was built and checked with JMeter 5.6.3.

---

## 3. Refining "concurrency and number of requests": industry-standard framing

One flat "N users, M requests" number is not how load tests are usually planned. The usual test types, applied to this system:

| Test type | Purpose | Suggested shape here |
|---|---|---|
| Smoke | Check that the plan and the environment work at all | 1 thread, 1 loop per stage |
| Load | Model the expected real peak, sustained | See the §4 defaults below |
| Stress | Find the breaking point | Raise `validate_consent` threads in steps (for example 20, 50, 100, 200) until the error rate or p95 latency crosses its limit |
| Soak / endurance | Catch leaks and exhaustion (connection pool, memory) that only show over time | Moderate threads (for example 10) with a very high loop count, run for hours, on `validate_consent` |
| Spike | A sudden burst, for example the bulk CSV breach-notification path | Not built yet. It needs JMeter's Ultimate Thread Group or a Synchronizing Timer to shape a burst. Left for later, to keep this plan small. |

Run smoke, then load, then stress, then soak, in that order. Don't jump straight to a large number. Each step shows that the plan and environment are sound before you trust the results of a bigger one.

### Sizing concurrency against a real constraint, not a round number

`PoolDB.java` sets HikariCP to `maximumPoolSize = 15` and `minimumIdle = 5`. That is the real limit on concurrent database work today. It is a better starting point than a guess.

- Load test baseline. Keep the write-heavy stages (`record_consent`, `withdraw_consent`) at about 5 to 10 threads or fewer. Each one holds a database connection for the whole call, and you want to measure normal behaviour, not queues you caused.
- `validate_consent`. It is the busiest path in production: every App calls it before every processing action, often many times per person. So push it past the pool size even in the load test, for example 20 to 30 threads against 15 connections. Then you see the queues and latency of a realistic peak, not just of a comfortable load.
- Stress test. Push `validate_consent` well past the pool size (100 or more), to find where the error rate or p95 latency breaks down. That point is the capacity number to record, not the thread count you started with.

### Traffic mix, not equal weighting

Real traffic is not split evenly across `_func` calls. `validate_consent` dominates, because it is called per processing action, not once per user. A suggested mix for the load test (a planning guide; the test plan does not enforce it):

| Stage | Suggested share |
|---|---|
| `validate_consent` | ~50% |
| `get_active_policy` (notice) | ~15% |
| `record_consent` (capture) | ~10% |
| Rights/dashboard reads | ~10% |
| Withdrawal/erasure | ~5% |
| Grievance | ~5% |
| Purge polling | ~5% |

### Thresholds (industry-typical defaults)

- Error rate: under 1% for a load test. First separate business errors from system errors. A business error is, for example, "no consent found" returned as a normal 200 with an empty result. A system error is a 5xx, a timeout or a reset connection. The plan's Response Assertions check only the HTTP status, not the body.
- Latency: as a first bar, p95 under 500ms and p99 under 1000ms for `validate_consent`. The calling App waits on it before it can act. Allow more for stages where time matters less, such as grievances and purge polling. Read these from the response time percentile table, per label, in the HTML Dashboard Report.
- Throughput: if you know your expected peak requests per second (from real fiduciary traffic), state it. If not, record the throughput the load test reaches at the target latency, and compare against it next time. Don't treat it as pass or fail on day one.

---

## 4. Configuring concurrency and request counts

Edit [`load-test.properties`](load-test.properties). This is where you set the concurrency and the number of requests:

```properties
base.url=http://localhost:8080

api.key=REPLACE_WITH_TEST_APP_API_KEY
api.secret=REPLACE_WITH_TEST_APP_API_SECRET
fiduciary.id=REPLACE_WITH_TEST_FIDUCIARY_UUID

policy.id=REPLACE_WITH_ACTIVE_POLICY_ID
purpose.id=REPLACE_WITH_PURPOSE_ID
user.id.prefix=loadtest_user_
existing.user.id=loadtest_seed_user

dummy.otp=1234
ramp.up.seconds=5

policy_notice.threads=10
policy_notice.loops=100

consent_capture.threads=5
consent_capture.loops=40

validate_consent.threads=25
validate_consent.loops=200

rights_dashboard.threads=5
rights_dashboard.loops=40

withdrawal_erasure.threads=5
withdrawal_erasure.loops=20

grievance.threads=5
grievance.loops=20

purge_polling.threads=3
purge_polling.loops=20

otp_login.threads=5
otp_login.loops=20
```

Each stage's total requests = `threads × loops`. There are two ways to change the load:

- Edit the properties file, for a lasting change.
- Override on the command line with `-Jstagename.threads=N -Jstagename.loops=M`, for a one-off run, without touching the file (see §5).

For a soak test, which runs for a set time rather than a set number of requests, the properties file has no setting today. Open the plan in the JMeter GUI and give that stage's Thread Group a Scheduler with a duration. Or set a very high `loops` value and stop the run yourself.

Before you run `validate_consent`, `rights_dashboard` or `grievance` for real, seed `existing.user.id` once. Then those reads hit a real record instead of "not found" every time. See the `curl` command in [`README.md`](README.md#seed-a-test-principal).

---

## 5. Running it

Use non-GUI mode. It is the only mode fit for real load; JMeter's own documentation advises against generating load from the GUI.

```bash
cd tests
jmeter -n -t consent-lifecycle-test.jmx -q load-test.properties \
  -l results.jtl -e -o report/
```

Override single values without editing the properties file:

```bash
jmeter -n -t consent-lifecycle-test.jmx -q load-test.properties \
  -Jvalidate_consent.threads=50 -Jvalidate_consent.loops=200 \
  -l results.jtl -e -o report/
```

Output:
- A live one-line summary per batch during the run: requests, throughput, errors and latency.
- `results.jtl`: every sample, for comparing runs or your own analysis.
- `report/index.html`: the full HTML Dashboard Report. It shows throughput over time, error % per request label, and response time percentiles (p50/p90/p95/p99) per stage.

See [`README.md`](README.md) for the prerequisites and the seed-user step before your first real run.

---

## 6. Known limitations of this v1

- Spike testing (a sudden burst) is not built. The bulk CSV breach-notification path (`report_breach` and the Job Manager) is the obvious candidate, if the plan is extended later with JMeter's Ultimate Thread Group or a Synchronizing Timer.
- Nothing is measured on the server side: no JVM, GC or connection pool figures. The plan only sees the latency and errors the client gets. If you suspect HikariCP pool exhaustion behind a sudden rise in latency, confirm it with the server logs or `jstat`. The pool has no metrics endpoint today. This is not tracked as a gap of its own, but raise it if it comes up again.
- There is no switch in the properties file to turn one stage on or off (see §4). To skip a stage, edit the plan in the JMeter GUI, or set its loop count very low.
