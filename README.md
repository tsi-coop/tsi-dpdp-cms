# TSI DPDP Consent Management System

An open-source consent management system compliant with India's DPDP Act, 2023.

TSI DPDP CMS serves two kinds of adopters.

- Data Fiduciaries, who host it themselves to manage the consents of their data principals.
- Platform Providers, who run it in multi-tenant (aggregator) mode to offer consent management as a service to one or more data fiduciaries, each as a separate tenant.

The two videos below show what it does and how it works.

- [Functionality overview](https://youtu.be/n9zM8ZFAKk8), 4 minutes: what the CMS does, and for whom.
- [TSI DPDP CMS in action](https://youtu.be/9M1tdKYvz3M), 10 minutes: every module, step by step.

For the full list of what it does, see [Features](docs/specs/features.md). To check the implementation against the DPDP Act and Rules, see the [Conformance Matrix](docs/specs/conformance.md).

## Before You Start

- It is built for technology teams. Engineers are needed to deploy it, connect it to applications (consent capture, consent checks, purge handling, webhooks), set secrets and TLS, and write a policy and RoPA. The consoles are for the DPO and operators, once the technical team has set it up. Business and legal teams should expect to work through their technology team or an integrator.
- The rights portal is for evaluation. The bundled portal lets implementers try the system. It is not a product for data principals.
- The CMS is not a registered Consent Manager. Here, CMS means this consent management platform. A Consent Manager under the DPDP Act and Rules is a separate, registered intermediary that acts for the Data Principal. Running this software, in single or aggregator mode, does not by itself make an organisation one.

## What's New

- Interoperability proposal (early draft). A separate project proposing how Consent Managers, data fiduciaries and data processors can exchange consent and erasure evidence. TSI DPDP CMS does not implement it yet. [Read more](#consent-manager-interoperability)
- [v0.7.x](RELEASE_NOTES.md) (latest release: v0.7.3). The database now keeps organisations apart, and production gets a restricted database account. Consent records cannot be changed, audit evidence is stronger, lawful guardians of persons with a disability are enforced, and there is health monitoring. Consents given before the Act can be loaded, access requests get a drafted summary, and breach messages say what the Rules require. An App can use purposes from more than one policy. Upgrading from v0.6.2 needs database scripts `db/40` to `db/49`, and some calls behave differently. See [what's new and how to upgrade](RELEASE_NOTES.md), or watch the video: [What's new in TSI DPDP CMS 0.7](https://youtu.be/Er-GPXwL2EI).
- Python port. [Intelehealth](https://intelehealth.org/), a tech nonprofit delivering quality healthcare where there is no doctor, now maintains a Python (FastAPI) port of TSI DPDP CMS for organisations that prefer a leaner Python stack. [Read more](#partners--community-ports)

## Learn More

- [Launch Note](https://techadvisory.substack.com/p/tsi-dpdp-cms-an-open-source-consent)
- [System Design](https://github.com/tsi-coop/tsi-dpdp-cms/blob/main/docs/design/TSI%20DPDP%20Consent%20Management%20System%20-%20System%20Design5.pdf)
- [Managing the Data Lifecycle](https://techadvisory.substack.com/p/managing-the-data-lifecycle-a-first)

## Installation

1.  Clone the repository to a separate folder
    ```bash
    git clone https://github.com/tsi-coop/tsi-dpdp-cms.git tsi-dpdp-cms-eval
    ```
    ```bash
    cd tsi-dpdp-cms-eval
    ```
2.  Set the one-time setup token

    Before the first start, create a random value and put it in a `.env` file next to `docker-compose.yml`:
    ```bash
    echo "TSI_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)" >> .env
    ```
    This step is required for security.

3.  Start the TSI DPDP CMS service
    ```bash
    sudo docker compose up -d
    ```

## Post-Installation Steps

Watch the two videos at the top of this page, then try each module yourself with the tour.

Open the tour in your browser: http://localhost:8080/tour

The tour has 18 cards, in six phases. Each card says who to sign in as, what to do and what you should see. The cards follow the in-action video chapter by chapter. Both use a made-up bookshop, Sunrise Books. Its values, files and sample customers are in the demo kit, [`examples/demo/sunrise-books`](examples/demo/sunrise-books/).

1. Set up (cards 1 to 4). Create the first Admin with the setup token, make a recovery key, onboard a fiduciary, and add the DPO, Operator and Auditor.
2. Configure (cards 5 to 7). Upload a policy, review its RoPA and publish it, then register an App and have the DPO activate it.
3. Consent in action (cards 8 to 12). Give and withdraw consent, check consent before use, set up the website widget with Google tags, publish a new version, and record a child's consent.
4. Rights, erasure and breach (cards 13 to 16). An access request and a nominee, a grievance, erasure with a legal hold, and a breach reported to the Board.
5. Audit and evidence (card 17). Verify the audit trail, issue an evidence certificate, and export reports.
6. For developers (card 18). The client API, the OpenAPI spec and webhooks.

The tour ends with Evaluation and Demonstrations: voice consent and the DPDP Wallet. They illustrate ideas built on the CMS, each with its own video.

## Guides

Done the tour? Now do it for your own organisation, in this order. All documents are listed in [docs](docs/README.md).

| Step | Guide | What you do | Video |
|---|---|---|---|
| 1. Define | [Implementation Guide](docs/guides/implementation-guide.md) | Find what data you collect and why. Write your RoPA and your policy. | [Define and publish](https://youtu.be/kaXTd7E5s6c) |
| 2. Set up and test | [DPO and Admin Guide](docs/guides/dpo-admin-guide.md) | Add your organisation and users, publish the policy, activate Apps and test in the rights portal. Later: breaches, reports and exports. |  |
| 3. Website | [Website Guide](docs/guides/website-consent-banner-integration-guide.md) | Add a consent banner: the hosted widget, or your own. | [Consent banner](https://youtu.be/7xzBdNAP0lE) |
| 3. Application | [System Integration Guide](docs/guides/system-integration-guide.md) | Record consent, check it before use, and handle erasure. Starts with a quickstart. | [Connect your app](https://youtu.be/oGzvv4ECThY) |
| 3. Events | [Webhook Guide](docs/guides/webhook-integration-guide.md), [Polling Guide](docs/guides/polling-integration-guide.md) | Receive notifications and purge requests in your systems. |  |
| 4. Understand | [Compliance Engine Guide](docs/guides/compliance-engine-guide.md) | When data is due for erasure, retention, legal holds and purge requests. | [Compliance engine](https://youtu.be/UMrzPrh95Cs) |
| 5. Go live | [Production Deployment](docs/guides/production-deployment-guide.md), [Backup and Restore](docs/guides/backup-and-restore-guide.md) | Secure the server, keep the database private, back up and upgrade. |  |

Step 3 is for developers. Take the parts you need.

### Special cases

| If you | Guide |
|---|---|
| Handle children's data, or persons with a lawful guardian | [Parental Consent Guide](docs/guides/parental-consent-guide.md) |
| Connect a chatbot, IVR or helpline CRM | [Chatbot and Voice Helpline Guide](docs/guides/chatbot-and-voice-integration-guide.md) |
| Build the CMS from source | [Local Development Guide](docs/guides/local-development-guide.md) |

### Security

| Topic | Documents |
|---|---|
| Roles, consent evidence and rights | [Access control](docs/security/access-control-rollout.md), [Consent capture](docs/security/consent-capture.md), [Access and correction requests](docs/security/rights-requests.md), [Nominations and purpose lifecycle](docs/security/nominations-and-purpose-lifecycle.md), [Erasure, retention and breach](docs/security/erasure-retention-breach.md) |
| Keys and records | [Key management](docs/security/KEY_MANAGEMENT.md), [Log and record retention](docs/security/LOG_RETENTION.md) |

## Standards

- Contributions and security: see [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).
- API spec: an OpenAPI 3.0 spec for the client API is at [`docs/api/openapi.yaml`](docs/api/openapi.yaml), with a viewer at `docs/api/index.html`.
- Accessibility: the Data Principal rights portal (`web/rights`) has ARIA roles, live regions, keyboard focus handling, form labels, dialogs that trap focus, and WCAG-AA colour contrast. The widget and tour pages label every consent toggle. An automated check (axe) found no issues on the portal tabs or the widget. A manual check with a screen reader is still to be done.
- Rate limiting: the principal OTP endpoints and the first-run setup endpoint are rate-limited, per target and per source IP.
- Testing: see the [Testing](#testing) section below for the regression suite and load test.

## Consent Manager Interoperability

The DPDP Rules 2025 expect Consent Managers to run platforms that work together, but leave the technical protocol open. We have published an early draft proposal, with working code, for how Consent Managers, data fiduciaries and data processors can exchange consent and erasure evidence. Every record is signed, so anyone can check it offline.

- Read the article: [DPDP Consent Managers: A Proposed Interoperability Protocol](https://techadvisory.substack.com/p/dpdp-consent-managers-a-proposed)
- Prefer to watch? [Big Picture Video](https://youtu.be/-TPHOimWYFY) and [Concept in Action](https://youtu.be/NoJVubLimtc)
- Specification and code: [tsi-coop/dpdp-interop-spec](https://github.com/tsi-coop/dpdp-interop-spec)

This is a separate project. It is an early draft: not a standard, and not legally reviewed. TSI DPDP CMS does not implement it yet. We would value your review and feedback.

Related articles:

- [Solving Consent Fatigue via Portable Consent Artefacts (PCA)](https://techadvisory.substack.com/p/dpdpa-solving-consent-fatigue-via)
- [Standardized Erasure Interface for DPDP Consent Management Systems](https://techadvisory.substack.com/p/the-need-for-standardized-erasure)
- [Visualising DPDP Consent Manager Interoperability](https://techadvisory.substack.com/p/visualizing-dpdp-consent-manager?r=1if4r7)

## Data Portability & Non-PII Extraction

Administrators can export configurations, audit logs and processing records in open formats:

* Formats. Settings, Records of Processing Activities (RoPA) and event data are in JSON and CSV. The DPO console exports the RoPA register as CSV.
* Open APIs. The system offers standard REST endpoints (see the [OpenAPI spec](docs/api/openapi.yaml)) and HMAC-signed webhooks (see the [Webhook Integration Guide](docs/guides/webhook-integration-guide.md)), so other data protection systems can connect and stay in sync.
* Data without identities. Settings, RoPA records and totals can be exported without any Data Principal's identity. Exports of individual consent or audit records may contain principal IDs. Treat them as personal data.

## Privacy, Security, & Compliance

* Compliance. Built for India's Digital Personal Data Protection (DPDP) Act, 2023. Audit and compliance entries are signed and cannot be changed. Consent withdrawal and erasure can be verified.
* Principal IDs. Send opaque IDs (a customer number or UUID) as the principal ID, not email addresses or phone numbers. The CMS stores IDs as plain text in its database and audit log, so the deployment must encrypt the disk and backups and use TLS. See [Key management](docs/security/KEY_MANAGEMENT.md).
* Rights portal. The portal in `web/rights` is for implementers to evaluate. Real data principals use your own application, which calls the CMS API.
* Security patches. We patch vulnerabilities as they are found. Use version 0.6.1 or later.
  - 0.5.1 fixed missing server-side login checks on the admin and DPO console pages and the first-run setup endpoint (CVE-2026-84840 / CVE-2026-84841).
  - 0.5.3 fixed the API checking request fields before the login, which let callers without a login discover parameter names (CVE-2026-108810, Low).
  - 0.6.1 worked around a heap out-of-bounds write in the bundled JDK's Base64 decoder (CVE-2026-114938, "Java4Shell") by turning off the faulty code path with a JVM flag, until the JDK is fixed.
  - 0.7.2 removed an email API key left in a test method in the code. The key is no longer active. See [Security Fix 6](docs/security-fixes/6.md).

  See the [release notes](RELEASE_NOTES.md) for details, and [`SECURITY.md`](SECURITY.md) to report a vulnerability.
* Community conduct. The [Code of Conduct](CODE_OF_CONDUCT.md) sets the expected behaviour and explains how to report harassment or abuse.

## Testing

- Regression tests. [`tests/regression-test-cases.md`](tests/regression-test-cases.md) is a living, versioned list of test cases. It covers the admin and DPO consoles, the rights portal, the client and public APIs, webhooks, and the whole purge lifecycle.
- Unit and database tests. `mvn clean test` runs the JUnit suite in [`tests/java`](tests/java). Tests that need PostgreSQL skip themselves unless `POSTGRES_HOST`, `POSTGRES_DB` and `DB_ENCRYPTION_KEY` are set. [`tests/README.md`](tests/README.md) explains how to run them against a throwaway database, including in enforce mode.
- Load testing. An [Apache JMeter](https://jmeter.apache.org/) load test in [`tests/`](tests/) runs the whole consent lifecycle against the client API: reading the notice, recording consent, checking it (`validate_consent`), dashboard reads, withdrawal and erasure, grievances, purge polling, and the guardian OTP login. See [`tests/README.md`](tests/README.md) to get started, and [`tests/load-testing-plan.md`](tests/load-testing-plan.md) for the method and sizing.
- Production setup rehearsal. [`tests/prod-setup-test.sh`](tests/prod-setup-test.sh) follows the Docker steps of the [Production Deployment Guide](docs/guides/production-deployment-guide.md) in a throwaway copy of the repo. It tries both a database in Docker and one on another server, and checks the result: non-root user, production mode, database SSL, and the database not exposed. Run `mvn package`, then `tests/prod-setup-test.sh`. See [`tests/README.md`](tests/README.md#production-setup-rehearsal).

## Release Notes

See [RELEASE_NOTES.md](RELEASE_NOTES.md) for the version history and upgrade steps.

## White-Labeling

Partners can rebrand the whole UI with one environment variable: the console, login screens, the rights portal, the evaluator tour and report footers.

```bash
BRAND_NAME=Acme Privacy
```

`BRAND_NAME` can be at most 12 characters, the length of the default name "TSI DPDP CMS". This is on purpose. Any name within the limit fits every layout (sidebars, title bars, report footers) with no redesign and no overflow. If `BRAND_NAME` is longer, the application refuses to start and says why, just as it does for `JWT_SECRET` and `DB_ENCRYPTION_KEY`. Leave it unset to keep the default name. Nothing else changes.

## Partners & Community Ports

TSI DPDP CMS is meant to be a small, reliable, open-source baseline: the minimum an organisation needs for DPDP compliance, and nothing more.

### Python port: Intelehealth

[Intelehealth](https://intelehealth.org/) is a tech nonprofit building an open-source telemedicine platform. It delivers quality healthcare where there is no doctor, connecting last-mile populations with primary care. It works with governments, NGOs and hospitals.

Intelehealth maintains [intelehealth-cmp-tsi](https://github.com/Intelehealth/intelehealth-cmp-tsi), a separate Python (FastAPI + PostgreSQL) port of TSI DPDP CMS. It suits organisations that prefer a leaner Python stack.

- Intelehealth maintains it, separately from this repository.
- It is kept in step with core releases through a shared roadmap and tracking document.
- Same approach: reliable, minimal, open.

Choose the Java core or the Python port to suit your stack. Issues specific to the port belong in its repository.

## License & Contributions

This project is open source under the Apache 2.0 License. You are free to fork, change and customise the code for your own technical or business needs, without restriction.

### Contributing Back to the Main Project

If you have built an improvement, bug fix or feature that would help the core platform, we would love to review it. To keep the main repository stable and secure, direct commits to the `main` branch are restricted.

To give your changes back to the project:

* Email the repository owner. Send a short summary of your changes and a link to your code branch to admin@tsicoop.org.

We review every contribution by hand for fit with the design, readability and long-term upkeep before we merge it. Thank you for following this process and helping us keep the core clean and resilient!
