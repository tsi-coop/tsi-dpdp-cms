# TSI DPDP Consent Management System

An open-source consent management system compliant with India's DPDP Act, 2023.

## Who It Is For

TSI DPDP CMS serves two categories of adopters. Both deployment modes are described in Section 1 (Introduction and positioning) of the [System Design document](https://github.com/tsi-coop/tsi-dpdp-cms/blob/main/docs/design/TSI%20DPDP%20Consent%20Management%20System%20-%20System%20Design5.pdf).

- **Data Fiduciaries**, who can self-host the solution to manage consents of their data principals
- **Platform Providers**, who can deploy the solution in multi-tenant (aggregator) mode to offer consent management as a service to one or more data fiduciaries, each as an isolated tenant

## Before You Start

- **Built for technology teams.** Deploying it, wiring it into applications (consent capture, consent validation, purge handling, webhooks), setting secrets and TLS, and compiling a policy and RoPA all need engineers. The consoles are for the DPO and operators after technical teams have integrated and configured it. Business and legal teams should expect to work through their technology team or an integrator.
- **Rights portal is an evaluation aid.** The bundled portal is for implementers to evaluate, not a product for data principals.
- **CMS is not a registered Consent Manager.** Here, *CMS* means this consent management platform. A *Consent Manager* under the DPDP Act and Rules is a separate, registered intermediary that acts for the Data Principal. Running this software, in single or aggregator mode, does not by itself make an organisation one.

## What's New

- **Interoperability proposal (early draft):** a separate project proposing how Consent Managers, data fiduciaries and data processors can exchange consent and erasure evidence. TSI DPDP CMS does not implement it yet. [Read more](#consent-manager-interoperability)
- **[v0.6.2](RELEASE_NOTES.md) (latest release):** a hosted website consent widget (one script tag, no backend) that can also tell **Google Consent Mode** what a visitor chose, so tags loaded through Google Tag Manager wait for consent, and the DPO now **activates every App** before its API key works. Also personas, a legal basis type on each purpose, asking everyone again after a policy change, and retention of anonymous visitors. **Upgrading from v0.6.1 needs database scripts `db/29` to `db/37`** and every new integration needs DPO activation: see [what's new and how to upgrade](RELEASE_NOTES.md).
- **[v0.6.1](https://github.com/tsi-coop/tsi-dpdp-cms/releases/tag/v0.6.1):** security patch for CVE-2026-114938 ("Java4Shell"), a Java vulnerability in Base64 decoding.
- **[v0.6](https://github.com/tsi-coop/tsi-dpdp-cms/releases/tag/v0.6):** operator MFA, roles and tenant isolation, a tamper-evident audit ledger, consent capture evidence, access/correction requests and nominations, purpose lifecycle, legal holds and Board breach intimation, and guidance on opaque principal IDs. See [what's new and how to upgrade](RELEASE_NOTES.md), and the full version history there.
- **Python port:** [Intelehealth](https://intelehealth.org/), a tech nonprofit delivering quality healthcare where there is no doctor, now maintains a Python (FastAPI) port of TSI DPDP CMS for organisations that prefer a leaner Python stack. [Read more](#partners--community-ports)

## Learn More

- [Launch Note](https://techadvisory.substack.com/p/tsi-dpdp-cms-an-open-source-consent)
- [The Big Picture - Video](https://youtu.be/caQFjwrZj9w)
- [System Design](https://github.com/tsi-coop/tsi-dpdp-cms/blob/main/docs/design/TSI%20DPDP%20Consent%20Management%20System%20-%20System%20Design5.pdf)
- [Managing the Data Lifecycle](https://techadvisory.substack.com/p/managing-the-data-lifecycle-a-first)

## Installation

1.  **Clone the repository to a separate folder**
    ```bash
    git clone https://github.com/tsi-coop/tsi-dpdp-cms.git tsi-dpdp-cms-eval
    ```
    ```bash
    cd tsi-dpdp-cms-eval
    ```
2.  **Set the one-time setup token**

    Before first boot, generate a random value and put it in a `.env` file next to `docker-compose.yml`:
    ```bash
    echo "TSI_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)" >> .env
    ```
    This is a mandatory security step.

3.  **Start the TSI DPDP CMS service**
    ```bash
    sudo docker compose up -d
    ```

## Post-Installation Steps

The system includes a pre-configured interactive tour designed for evaluators and administrators.

**Access the Tour**: Open your browser and navigate to:
http://localhost:8080/tour

Follow the Guided Journey:

1. System Setup: Open `/console/setup/init.html`, enter the `TSI_BOOTSTRAP_TOKEN` value from step 2 as the Setup Token, and configure your master admin credentials.

2. Fiduciary Provisioning: Onboard your Fiduciaries, register Apps, and publish Multilingual Data Policies. Since v0.6.2 the DPO must also activate each App before its API key works (a website can instead, or as well, use the hosted widget, set up under Apps -> Manage); the video predates this step. [Watch Video](https://youtu.be/216gZPlokuM)

3. ROPA Definition and Policy Creation: Define Records of Processing Activities for every data processing purpose, validate DPO accountability fields, and generate compliance reports. [Watch Video](https://youtu.be/O_yhxu2o4Mc)

4. User Rights Management: Notice & capture, purpose-limited verification, and exercise of rights: view artefacts, withdraw, and grievances. [Watch Video](https://youtu.be/nlthzXlBc1M)

5. Consent Verifier: Test real-time API validation used by Data Processors to ensure purpose-limited processing.

6. Enforcement Logic: View the logic for technical data deletion, retention periods, and audit trail integrity. [Managing the Data Lifecycle](https://techadvisory.substack.com/p/managing-the-data-lifecycle-a-first)

7. Compliance Management: Comprehensive video walkthrough of the administrative console for managing compliance workflows. [Watch Video](https://youtu.be/TE27zu859_s)

8. Grievance Management: Section 13: Review, assign, and resolve grievances raised by Data Principals within statutory timelines. [Watch Video](https://youtu.be/OGrfJgHgmJg)

9. Breach Notification: Section 8(6): Report a breach, notify affected Principals, track the 72-hour notification deadline (configurable, with a countdown and overdue state on the DPO Dashboard), generate the PDF record, and bulk-notify via CSV upload through the Job Manager. [Watch Video](https://youtu.be/lHOAQSIrxh8)

10. Legal Module: Turn activity logs into verified, BSA Section 63-compliant digital evidence that holds up in court and meets regulatory rules. [Watch Video](https://youtu.be/neS4x46erHA) | [Securing Court-Ready Evidence under BSA Section 62](https://techadvisory.substack.com/p/dpdp-consent-manager-securing-court)

11. System Integration: API specifications for Data Fiduciaries and Processors to integrate CMS logic into backend technical stacks. [Watch Video](https://youtu.be/P6kY9aBc_gM)

12. Verifiable Parental Consent: Experience the Section 9 workflow: recording verifiable parental consent for learners under 18. The demo uses a placeholder OTP for guardian identification; an OTP alone is not strong verification, see the [Parental Consent Guide](docs/guides/parental-consent-guide.md#is-an-otp-enough-for-verifiable-consent). [Watch Video](https://youtu.be/kz4idKMBLXk)

13. DPDP Wallet Demo: Experience portable privacy. Checkout the [DPDP Wallet](https://techadvisory.substack.com/p/dpdpa-solving-consent-fatigue-via) concept, then download your PCA from the User Dashboard to manage your processing rights independently. [Watch Video](https://youtu.be/1N4TYXfamsw)

14. Password Recovery: Explore the "break-glass" account recovery mechanism using secure Master Recovery Keys. [Watch Video](https://youtu.be/LYouy1cqiGE)

15. Voice Consent Gateway: Experience hands-free, granular consent collection using Sarvam AI (TTS/STT) to obtain informed voice affirmations for processing purposes. [Watch Video](https://youtu.be/d6WuPd0mr9U) | [DPDP Inclusion: Interactive Voice Consent using Sarvam AI](https://techadvisory.substack.com/p/dpdp-inclusion-voice-consent-gateway)

16. Partner White Labeling: See how the `BRAND_NAME` environment variable rebrands the console, rights portal, tour, and report footers for partner deployments. [Watch Video](https://youtu.be/DyU4GI_3-DY)

17. Website Consent Widget (v0.6.2): As the DPO, set up and activate the hosted widget under **Apps -> Manage -> Hosted widget**, then open the sample site in [`examples/integration/website-widget`](examples/integration/website-widget/) to see the banner, preference centre and script gating. Written steps: [System Integration Guide](docs/guides/system-integration-guide.md#website-consent-widget).
18. Google Tag Manager and Consent Mode (v0.6.2): As the DPO, open the **Google tags** step of the widget setup and tick which Google consent types each purpose controls. Then run [`examples/integration/website-gtm`](examples/integration/website-gtm/) to see Google told "denied" until the visitor agrees, and the container's tags firing only afterwards. Written steps: [System Integration Guide](docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode).

## Guides

Pick the guide for your role:

| Your role | Guide | Covers |
|---|---|---|
| Compliance officers, DPOs, and the engineers configuring policy with them | [Implementation Guide](docs/guides/implementation-guide.md) | Data discovery, RoPA authoring, JSON policy compilation, DPIA, the policy publishing/lifecycle workflow, and activating Apps (including the website widget) before they go live. |
| Developers at Data Fiduciaries/Processors integrating the client API | [System Integration Guide](docs/guides/system-integration-guide.md) | Authentication, permission scopes, DPO activation of your App, the hosted website widget, and the policy/consent/grievance/purge endpoints for capturing consent and validating processing in real time. |
| Developers consuming notification and purge events after the fact | [Webhook Integration Guide](docs/guides/webhook-integration-guide.md)<br><br>[Client Polling Integration Guide](docs/guides/polling-integration-guide.md) | Push delivery (HMAC-SHA256-signed webhooks for Notification/Purge/OTP, v0.4.8+) and its reliable pull-based counterpart - the reconciliation path for anything a missed webhook delivery would drop. |
| DPOs, security reviewers and DevOps turning on the v0.6 safeguards | [Access control rollout](docs/security/access-control-rollout.md)<br><br>[Consent capture](docs/security/consent-capture.md)<br><br>[Access and correction requests](docs/security/rights-requests.md)<br><br>[Nominations and purpose lifecycle](docs/security/nominations-and-purpose-lifecycle.md)<br><br>[Erasure, retention and breach](docs/security/erasure-retention-breach.md) | How roles and tenant checks work, what consent evidence is recorded, the rights workflows, legal holds and the Board deadline, and the settings that control each. |
| DevOps and security owners | [Key management](docs/security/KEY_MANAGEMENT.md)<br><br>[Log and record retention](docs/security/LOG_RETENTION.md) | Which secret protects what, what is lost if one goes missing, the required infrastructure controls (disk encryption, TLS, backups) and how long each record is kept. |
| Developers building from source | [Local Development Guide](docs/guides/local-development-guide.md) | Prerequisites (JDK, Maven, Docker, Jetty) and step-by-step build/run instructions, for both Docker and non-Docker setups. |
| DevOps / system administrators going to production | [Production Deployment Guide](docs/guides/production-deployment-guide.md) | Secrets management, running as a non-root user, disk encryption, data-tier isolation, and offsite backups, for both Docker and Binary installs. |
| DevOps / system administrators protecting the data | [Backup and Restore Guide](docs/guides/backup-and-restore-guide.md) | What to back up (database, reports, encrypted `.env` and signing keystore), scheduling, proving a backup restores, and disaster recovery, using the scripts in [`backup/`](backup/). |
| Developers integrating a chatbot, IVR, or helpline CRM | [Chatbot and Voice Helpline Integration Guide](docs/guides/chatbot-and-voice-integration-guide.md) | Architecture diagrams, conversational and call lifecycles, and guardrails (deterministic consent, gated tool calls, unified phone-hash identity) for conversational channels. |
| Developers and DPOs handling children's data (Section 9) | [Parental Consent Guide](docs/guides/parental-consent-guide.md) | The call sequence for recording guardian consent, what the CMS stores, the Minor Consent Audit for DPOs and auditors, and what the CMS does not verify. |
| Web teams that want the quickest route to a cookie / consent banner | [Website consent widget](docs/guides/system-integration-guide.md#website-consent-widget) | One script tag served by the CMS, no backend and no API key, for anonymous visitors. The DPO sets it up and activates it; runnable sample in [`examples/integration/website-widget`](examples/integration/website-widget/). Sites that load tags through Google Tag Manager: [Google Tag Manager and Consent Mode](docs/guides/system-integration-guide.md#google-tag-manager-and-google-consent-mode). |
| Web developers adding a cookie / consent banner and privacy notice to a website with their own backend | [Website Consent Banner Integration Guide](docs/guides/website-consent-banner-integration-guide.md) | Standalone drop-in banner and preference center, script gating, a privacy notice page rendered from the published policy, the backend proxy that keeps API credentials off the browser, and anonymous-to-logged-in user linking. Runnable reference and sample website policy/RoPA in [`examples/integration/website-consent`](examples/integration/website-consent/), [`examples/policy/website`](examples/policy/website/) and [`examples/ropa/website`](examples/ropa/website/). |

## Standards

- **Contribution & security process:** see [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).
- **API spec:** an OpenAPI 3.0 spec for the client API lives at [`docs/api/openapi.yaml`](docs/api/openapi.yaml) (static viewer at `docs/api/index.html`).
- **Accessibility:** the Data Principal rights portal (`web/rights`) has ARIA roles, live regions, keyboard focus management, semantic form labels, and WCAG-AA color contrast.
- **Rate limiting:** the principal OTP request/verification endpoints and the first-run bootstrap endpoint are rate-limited, both per-target and per-source-IP.
- **Testing:** see the [Testing](#testing) section below for the regression suite and load test.

## Consent Manager Interoperability

The DPDP Rules 2025 expect Consent Managers to run interoperable platforms, and leave the technical protocol open. We have published an early draft proposal, with working code, for how Consent Managers, data fiduciaries and data processors can exchange consent and erasure evidence. Every record is signed, so anyone can check it offline.

- **Read the article:** [DPDP Consent Managers: A Proposed Interoperability Protocol](https://techadvisory.substack.com/p/dpdp-consent-managers-a-proposed)
- **Prefer to watch?** [Big Picture Video](https://youtu.be/-TPHOimWYFY) and [Concept in Action](https://youtu.be/NoJVubLimtc)
- **Specification and code:** [tsi-coop/dpdp-interop-spec](https://github.com/tsi-coop/dpdp-interop-spec)

This is a separate project. It is an early draft: not a standard, and not legally reviewed. TSI DPDP CMS does not implement it yet. We would value your review and feedback.

**Related Articles**

- [Solving Consent Fatigue via Portable Consent Artefacts (PCA)](https://techadvisory.substack.com/p/dpdpa-solving-consent-fatigue-via)
- [Standardized Erasure Interface for DPDP Consent Management Systems](https://techadvisory.substack.com/p/the-need-for-standardized-erasure)
- [Visualising DPDP Consent Manager Interoperability](https://techadvisory.substack.com/p/visualizing-dpdp-consent-manager?r=1if4r7)

## Data Portability & Non-PII Extraction

The TSI DPDP CMS lets administrators export system-generated configurations, audit logs, and processing definitions in open, non-proprietary formats:

* **Formats Supported:** Administrative configuration, Record of Processing Activities (RoPA) records, and event data are structured in JSON and CSV. The RoPA registry can be exported as CSV from the DPO console.
* **Interoperable APIs:** The system exposes standard REST API endpoints (see the [OpenAPI spec](docs/api/openapi.yaml)) and HMAC-signed webhooks (see the [Webhook Integration Guide](docs/guides/webhook-integration-guide.md)), allowing integration and synchronization with external data protection systems.
* **Non-PII Separation:** System configuration, RoPA definitions, and aggregate metrics can be extracted without Data Principal identities. Exports that reference individual consent or audit records may contain principal identifiers and should be handled as personal data.

## Privacy, Security, & Compliance

* **Regulatory Compliance:** Built in accordance with India's Digital Personal Data Protection (DPDP) Act, 2023, with signed, immutable audit and compliance log entries and verifiable consent withdrawal and erasure workflows.
* **Principal IDs:** send opaque IDs (a customer number or UUID), not email addresses or phone numbers, as the principal ID. The CMS stores IDs as plain text in its database and audit log, so the deployment must encrypt the disk and backups and use TLS. See [Key management](docs/security/KEY_MANAGEMENT.md).
* **Rights portal:** the portal in `web/rights` is an evaluation tool for implementers. Real data principals use your own application, which calls the CMS API.
* **Security Patching:** This repository actively patches and mitigates vulnerabilities. Standard deployments should use version 0.6.1 or later. Version 0.5.1 fixed missing server-side authentication on the admin and DPO console pages and on the first-run setup endpoint (CVE-2026-84840 / CVE-2026-84841); version 0.5.3 fixed the API dispatcher validating request payloads before authentication, which let unauthenticated callers enumerate parameter names (CVE-2026-108810, Low); version 0.6.1 mitigated a heap out-of-bounds write in the bundled JDK's Base64 decoder intrinsic (CVE-2026-114938, "Java4Shell") by disabling the vulnerable intrinsic via a JVM flag, pending an upstream JDK fix. See the [release notes](RELEASE_NOTES.md) for details and [`SECURITY.md`](SECURITY.md) for how to report vulnerabilities.
* **Community Conduct:** Participation in the project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md), which sets expected behavior and explains how to report harassment or abuse.

## Testing

- **Regression tests:** [`tests/regression-test-cases.md`](tests/regression-test-cases.md) is a living, versioned suite of test cases covering the admin/DPO consoles, the data principal rights portal, the client and public APIs, webhooks, and the full purge lifecycle.
- **Unit and database tests:** `mvn clean test` runs the JUnit suite in [`tests/java`](tests/java). Tests that need PostgreSQL skip themselves unless `POSTGRES_HOST`, `POSTGRES_DB` and `DB_ENCRYPTION_KEY` are set; [`tests/README.md`](tests/README.md) explains how to run them against a throwaway database, including in enforce mode.
- **Load testing:** a runnable [Apache JMeter](https://jmeter.apache.org/) load test lives in [`tests/`](tests/), covering the full consent lifecycle against the client API: notice/policy retrieval, consent capture, processing validation (`validate_consent`), rights/dashboard reads, withdrawal/erasure, grievances, purge polling, and the full guardian OTP login round trip. See [`tests/README.md`](tests/README.md) for a quick-start and [`tests/load-testing-plan.md`](tests/load-testing-plan.md) for methodology and sizing guidance.
- **Production setup rehearsal:** [`tests/prod-setup-test.sh`](tests/prod-setup-test.sh) follows the Docker steps of the [Production Deployment Guide](docs/guides/production-deployment-guide.md) in a throwaway copy of the repo, for both a database in Docker and a database on a different server, and checks the result (non-root user, production mode, database SSL, database not exposed). Run `mvn package`, then `tests/prod-setup-test.sh`. See [`tests/README.md`](tests/README.md#production-setup-rehearsal).

## Release Notes

The v0.6.2 changes, and the database scripts to apply when upgrading, are described under "v0.6.2" in [RELEASE_NOTES.md](RELEASE_NOTES.md). The previous release is [v0.6.1](https://github.com/tsi-coop/tsi-dpdp-cms/releases/tag/v0.6.1).

See [RELEASE_NOTES.md](RELEASE_NOTES.md) for the full version history.

## White-Labeling

Partners can rebrand the entire UI - console, login screens, the data-principal rights portal, the evaluator tour, and report footers - with a single environment variable:

```bash
BRAND_NAME=Acme Privacy
```

`BRAND_NAME` is capped at **12 characters**, the exact length of the default brand "TSI DPDP CMS". The cap is intentional: it guarantees any compliant partner name is a drop-in replacement that fits every layout (sidebar widths, title bars, report footers) without redesign or risk of overflow. If `BRAND_NAME` is set but exceeds the limit, the application refuses to start with a clear error - the same fail-fast behavior as `JWT_SECRET` and `DB_ENCRYPTION_KEY`. Leave it unset to keep the default branding; nothing else changes.

## Partners & Community Ports

TSI DPDP CMS is deliberately a small, reliable, open-source baseline: the minimum an organisation needs for DPDP compliance, nothing more.

### Python port: Intelehealth

[**Intelehealth**](https://intelehealth.org/) is a tech nonprofit building an open-source telemedicine platform that delivers quality healthcare where there is no doctor, connecting last-mile populations with primary care. It works with governments, NGOs and hospitals.

Intelehealth maintains [**intelehealth-cmp-tsi**](https://github.com/Intelehealth/intelehealth-cmp-tsi), a standalone Python (FastAPI + PostgreSQL) port of TSI DPDP CMS. It suits organisations that prefer a leaner Python stack.

- **Maintained by Intelehealth**, independently of this repository.
- **Kept in sync** with core releases through a shared roadmap and tracking document.
- **Same philosophy:** reliable, minimal, open.

Choose the Java core or the Python port based on your stack. Issues specific to the port belong in its repository.

## License & Contributions

This project is fully open-source and distributed under the **Apache 2.0 License**. You are completely free to fork, modify, and customize the codebase to fit your specific technical or enterprise needs without any restriction.

### Contributing Back to the Main Project
If you have built an optimization, bug fix, or feature extension that you believe would add value to the core platform, we would love to review it. To ensure the main repository remains highly stable and securely managed, direct commits to the `main` branch are restricted.

If you wish to give back your changes to the project, please follow this process:

* **Email the Repository Owner:** Send a brief summary of your modifications and a link to your code branch directly to **admin@tsicoop.org**.

Every contribution is manually evaluated for architectural alignment, readability, and long-term maintenance impact before integration. Thank you for respecting this workflow and helping us maintain a clean, resilient core!

