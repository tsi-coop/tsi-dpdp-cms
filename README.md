# TSI DPDP Consent Management System

An open-source consent management system compliant with India's DPDP Act, 2023.

## Who It Is For

TSI DPDP CMS serves two kinds of adopters.

- Data Fiduciaries, who host it themselves to manage the consents of their data principals.
- Platform Providers, who run it in multi-tenant (aggregator) mode to offer consent management as a service to one or more data fiduciaries, each as a separate tenant.

## Before You Start

- It is built for technology teams. Engineers are needed to deploy it, connect it to applications (consent capture, consent checks, purge handling, webhooks), set secrets and TLS, and write a policy and RoPA. The consoles are for the DPO and operators, once the technical team has set it up. Business and legal teams should expect to work through their technology team or an integrator.
- The rights portal is for evaluation. The bundled portal lets implementers try the system. It is not a product for data principals.
- The CMS is not a registered Consent Manager. Here, CMS means this consent management platform. A Consent Manager under the DPDP Act and Rules is a separate, registered intermediary that acts for the Data Principal. Running this software, in single or aggregator mode, does not by itself make an organisation one.

## What's New

- Interoperability proposal (early draft). A separate project proposing how Consent Managers, data fiduciaries and data processors can exchange consent and erasure evidence. TSI DPDP CMS does not implement it yet. [Read more](#consent-manager-interoperability)
- [v0.6.2](RELEASE_NOTES.md) (latest release). A hosted website consent widget (one script tag, no backend) that can also tell Google Consent Mode what a visitor chose. The DPO now activates every App before its API key works. Also personas, legitimate uses (s.7) and the s.7 register, asking everyone again after a policy change, no tracking or targeted ads for children (s.9(3)), and the withdrawal route and Board complaint in every notice. Upgrading from v0.6.1 needs database scripts `db/29` to `db/39`, and every new integration needs DPO activation. See [what's new and how to upgrade](RELEASE_NOTES.md).
- [v0.6.1](https://github.com/tsi-coop/tsi-dpdp-cms/releases/tag/v0.6.1). A security patch for CVE-2026-114938 ("Java4Shell"), a Java flaw in Base64 decoding.
- [v0.6](https://github.com/tsi-coop/tsi-dpdp-cms/releases/tag/v0.6). Operator MFA, roles and tenant isolation, a tamper-evident audit ledger, consent capture evidence, access and correction requests, nominations, purpose lifecycle, legal holds, Board breach intimation, and guidance on opaque principal IDs. See [what's new and how to upgrade](RELEASE_NOTES.md), and the full version history there.
- Python port. [Intelehealth](https://intelehealth.org/), a tech nonprofit delivering quality healthcare where there is no doctor, now maintains a Python (FastAPI) port of TSI DPDP CMS for organisations that prefer a leaner Python stack. [Read more](#partners--community-ports)

## Learn More

- [Launch Note](https://techadvisory.substack.com/p/tsi-dpdp-cms-an-open-source-consent)
- [The Big Picture - Video](https://youtu.be/caQFjwrZj9w)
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

The system comes with an interactive tour for evaluators and administrators.

Open the tour in your browser: http://localhost:8080/tour

Then follow the guided journey:

1. System Setup. Open `/console/setup/init.html`. Enter the `TSI_BOOTSTRAP_TOKEN` value from step 2 as the Setup Token, and create the master admin account.

2. Fiduciary Provisioning. Onboard your Fiduciaries, register Apps, and publish policies in several languages. Since v0.6.2 the DPO must also activate each App before its API key works. A website can use the hosted widget instead, or as well, set up under Apps -> Manage. The video is older than this step. [Watch Video](https://youtu.be/216gZPlokuM)

3. ROPA Definition and Policy Creation. Define Records of Processing Activities for every purpose, check the DPO accountability fields, and create compliance reports. [Watch Video](https://youtu.be/O_yhxu2o4Mc)

4. User Rights Management. Notice and consent capture, checks limited to a purpose, and using rights: view records, withdraw, and raise grievances. [Watch Video](https://youtu.be/nlthzXlBc1M)

5. Consent Verifier. Try the real-time API check that Data Processors use to make sure processing stays within its purpose.

6. Enforcement Logic. See how data deletion, retention periods and the audit trail work. [Managing the Data Lifecycle](https://techadvisory.substack.com/p/managing-the-data-lifecycle-a-first)

7. Compliance Management. A video tour of the admin console for compliance work. [Watch Video](https://youtu.be/TE27zu859_s)

8. Grievance Management. Section 13: review, assign and resolve grievances from Data Principals within the legal timelines. [Watch Video](https://youtu.be/OGrfJgHgmJg)

9. Breach Notification. Section 8(6): report a breach, notify the affected Principals, and track the 72-hour deadline. The deadline can be shortened, and the DPO Dashboard shows a countdown and an overdue state. Create the PDF record, and notify many people at once by uploading a CSV to the Job Manager. [Watch Video](https://youtu.be/lHOAQSIrxh8)

10. Legal Module. Turn activity logs into verified digital evidence under BSA Section 63, fit for court and for regulators. [Watch Video](https://youtu.be/neS4x46erHA) | [Securing Court-Ready Evidence under BSA Section 62](https://techadvisory.substack.com/p/dpdp-consent-manager-securing-court)

11. System Integration. API specifications for Data Fiduciaries and Processors to connect the CMS to their backends. [Watch Video](https://youtu.be/P6kY9aBc_gM)

12. Verifiable Parental Consent. Try the Section 9 workflow: recording verifiable parental consent for learners under 18. The demo uses a placeholder OTP to identify the guardian. An OTP alone is not strong verification; see the [Parental Consent Guide](docs/guides/parental-consent-guide.md#is-an-otp-enough-for-verifiable-consent). [Watch Video](https://youtu.be/kz4idKMBLXk)

13. DPDP Wallet Demo. Try portable privacy. Read about the [DPDP Wallet](https://techadvisory.substack.com/p/dpdpa-solving-consent-fatigue-via) idea, then download your PCA from the User Dashboard to manage your processing rights yourself. [Watch Video](https://youtu.be/1N4TYXfamsw)

14. Password Recovery. See the "break-glass" account recovery, which uses secure Master Recovery Keys. [Watch Video](https://youtu.be/LYouy1cqiGE)

15. Voice Consent Gateway. Try hands-free consent collection per purpose, using Sarvam AI (TTS/STT) to get informed spoken agreement. [Watch Video](https://youtu.be/d6WuPd0mr9U) | [DPDP Inclusion: Interactive Voice Consent using Sarvam AI](https://techadvisory.substack.com/p/dpdp-inclusion-voice-consent-gateway)

16. Partner White Labeling. See how the `BRAND_NAME` environment variable rebrands the console, rights portal, tour and report footers for partner deployments. [Watch Video](https://youtu.be/DyU4GI_3-DY)

17. Website Consent Widget (v0.6.2). As the DPO, set up and activate the hosted widget under Apps -> Manage -> Hosted widget. Then open the sample site in [`examples/integration/website-widget`](examples/integration/website-widget/) to see the banner, preference centre and script gating. Written steps: [System Integration Guide](docs/guides/system-integration-guide.md#website-consent-widget).

18. Google Tag Manager and Consent Mode (v0.6.2). As the DPO, open the Google tags step of the widget setup and tick which Google consent types each purpose controls. Then run [`examples/integration/website-gtm`](examples/integration/website-gtm/). Google is told "denied" until the visitor agrees, and the container's tags fire only after that. Written steps: [System Integration Guide](docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode).

## Guides

Pick the guide for your role:

| Your role | Guide | Covers |
|---|---|---|
| Compliance officers, DPOs, and the engineers who set up policies with them | [Implementation Guide](docs/guides/implementation-guide.md) | Data discovery, writing the RoPA and the JSON policy, the legal basis of each purpose, DPIA, publishing policies, and activating Apps (including the website widget) before they go live. |
| Developers at Data Fiduciaries and Processors using the client API | [System Integration Guide](docs/guides/system-integration-guide.md) | Logins, permission scopes, DPO activation of your App, the hosted website widget, and the policy, consent, grievance and purge endpoints for recording consent and checking processing. |
| Developers receiving notification and purge events | [Webhook Integration Guide](docs/guides/webhook-integration-guide.md)<br><br>[Client Polling Integration Guide](docs/guides/polling-integration-guide.md) | Webhooks for Notification, Purge and OTP events, signed with HMAC-SHA256, and polling, the reliable route that catches anything a webhook missed. |
| DPOs, security reviewers and DevOps turning on the v0.6 safeguards | [Access control rollout](docs/security/access-control-rollout.md)<br><br>[Consent capture](docs/security/consent-capture.md)<br><br>[Access and correction requests](docs/security/rights-requests.md)<br><br>[Nominations and purpose lifecycle](docs/security/nominations-and-purpose-lifecycle.md)<br><br>[Erasure, retention and breach](docs/security/erasure-retention-breach.md) | How roles and tenant checks work, what consent evidence is kept, the rights workflows, legal holds, the Board deadline, and the settings for each. |
| DevOps and security owners | [Key management](docs/security/KEY_MANAGEMENT.md)<br><br>[Log and record retention](docs/security/LOG_RETENTION.md) | Which secret protects what, what is lost if one goes missing, the infrastructure controls you need (disk encryption, TLS, backups), and how long each record is kept. |
| Developers building from source | [Local Development Guide](docs/guides/local-development-guide.md) | What to install (JDK, Maven, Docker, Jetty) and how to build and run it, with or without Docker. |
| DevOps and system administrators going to production | [Production Deployment Guide](docs/guides/production-deployment-guide.md) | Secrets, a non-root user, disk encryption, keeping the database private, offsite backups and upgrades, for Docker and Binary installs. |
| DevOps and system administrators protecting the data | [Backup and Restore Guide](docs/guides/backup-and-restore-guide.md) | What to back up (database, reports, encrypted `.env` and signing keystore), scheduling, proving a backup restores, and disaster recovery, with the scripts in [`scripts/`](scripts/). |
| Developers connecting a chatbot, IVR or helpline CRM | [Chatbot and Voice Helpline Integration Guide](docs/guides/chatbot-and-voice-integration-guide.md) | Diagrams, the chat and call flows, and the rules to follow: consent in plain code, a check before every tool, and one phone-hash ID across systems. |
| Developers and DPOs handling children's data (Section 9) | [Parental Consent Guide](docs/guides/parental-consent-guide.md) | The calls for recording guardian consent, what the CMS stores, the Minor Consent Audit, no tracking or targeted ads for children, and what the CMS does not check. |
| Web teams who want the quickest cookie and consent banner | [Website consent widget](docs/guides/system-integration-guide.md#website-consent-widget) | One script tag served by the CMS, with no backend and no API key, for anonymous visitors. The DPO sets it up and activates it. A working sample is in [`examples/integration/website-widget`](examples/integration/website-widget/). Sites that load tags through Google Tag Manager: [Google Tag Manager and Consent Mode](docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode). |
| Web developers adding a cookie and consent banner and privacy notice, with their own backend | [Website Consent Banner Integration Guide](docs/guides/website-consent-banner-integration-guide.md) | A banner and preference centre you host, script gating, a privacy notice built from the published policy, a backend that keeps API keys out of the browser, and linking anonymous visitors to accounts at login. A working example and a sample website policy and RoPA are in [`examples/integration/website-consent`](examples/integration/website-consent/), [`examples/policy/website`](examples/policy/website/) and [`examples/ropa/website`](examples/ropa/website/). |

## Standards

- Contributions and security: see [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).
- API spec: an OpenAPI 3.0 spec for the client API is at [`docs/api/openapi.yaml`](docs/api/openapi.yaml), with a viewer at `docs/api/index.html`.
- Accessibility: the Data Principal rights portal (`web/rights`) has ARIA roles, live regions, keyboard focus handling, form labels, and WCAG-AA colour contrast.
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

  See the [release notes](RELEASE_NOTES.md) for details, and [`SECURITY.md`](SECURITY.md) to report a vulnerability.
* Community conduct. The [Code of Conduct](CODE_OF_CONDUCT.md) sets the expected behaviour and explains how to report harassment or abuse.

## Testing

- Regression tests. [`tests/regression-test-cases.md`](tests/regression-test-cases.md) is a living, versioned list of test cases. It covers the admin and DPO consoles, the rights portal, the client and public APIs, webhooks, and the whole purge lifecycle.
- Unit and database tests. `mvn clean test` runs the JUnit suite in [`tests/java`](tests/java). Tests that need PostgreSQL skip themselves unless `POSTGRES_HOST`, `POSTGRES_DB` and `DB_ENCRYPTION_KEY` are set. [`tests/README.md`](tests/README.md) explains how to run them against a throwaway database, including in enforce mode.
- Load testing. An [Apache JMeter](https://jmeter.apache.org/) load test in [`tests/`](tests/) runs the whole consent lifecycle against the client API: reading the notice, recording consent, checking it (`validate_consent`), dashboard reads, withdrawal and erasure, grievances, purge polling, and the guardian OTP login. See [`tests/README.md`](tests/README.md) to get started, and [`tests/load-testing-plan.md`](tests/load-testing-plan.md) for the method and sizing.
- Production setup rehearsal. [`tests/prod-setup-test.sh`](tests/prod-setup-test.sh) follows the Docker steps of the [Production Deployment Guide](docs/guides/production-deployment-guide.md) in a throwaway copy of the repo. It tries both a database in Docker and one on another server, and checks the result: non-root user, production mode, database SSL, and the database not exposed. Run `mvn package`, then `tests/prod-setup-test.sh`. See [`tests/README.md`](tests/README.md#production-setup-rehearsal).

## Release Notes

The v0.6.2 changes, and the database scripts to apply when upgrading, are under "v0.6.2" in [RELEASE_NOTES.md](RELEASE_NOTES.md). The previous release is [v0.6.1](https://github.com/tsi-coop/tsi-dpdp-cms/releases/tag/v0.6.1).

See [RELEASE_NOTES.md](RELEASE_NOTES.md) for the full version history.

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
