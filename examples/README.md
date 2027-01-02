# Examples

Working samples to copy from. Start with the row that matches what you want.

| I want to | Start here |
|---|---|
| Put a consent banner on a website, with one script tag | [`website/widget/`](website/widget/) |
| Use that banner with Google Tag Manager | [`website/widget-gtm/`](website/widget-gtm/) |
| Build my own banner behind my backend | [`website/own-banner/`](website/own-banner/) |
| Connect an application, end to end | [`backend/quickstart/`](backend/quickstart/) |
| Test giving, withdrawing and erasing consent | [`backend/consent/`](backend/consent/) |
| Test grievances | [`backend/grievance/`](backend/grievance/) |
| Receive notifications | [`backend/notifications/`](backend/notifications/) |
| Handle purge requests | [`backend/purge/`](backend/purge/) |
| Record consent from a lawful guardian | [`backend/guardian/`](backend/guardian/) |
| Try the product with a ready-made organisation | [`demo/sunrise-books/`](demo/sunrise-books/) |

Building a website? Try the widget first. Connecting an application? Try the quickstart first.

In every case the DPO must publish a policy and activate your App before calls work.

Full product integrations, such as WordPress or Shopify, are built by partners on the SDKs.

## Sample policies

Each policy in `policy/` is ready to upload in the DPO console. The matching file in `ropa/` is the DPO's blueprint, used to check the RoPA the CMS derives.

| Policy | For | Languages | Blueprint |
|---|---|---|---|
| [`policy/datacentre/stratus_visitor_v1.json`](policy/datacentre/stratus_visitor_v1.json) | offline visitor | en, hi | [blueprint](ropa/datacentre/stratus_visitor_v1.txt) |
| [`policy/education/vidya_learner_v1.json`](policy/education/vidya_learner_v1.json) | minor, data principal | en, hi | [blueprint](ropa/education/vidya_learner_v1.txt) |
| [`policy/finance/varam_borrower_v1.json`](policy/finance/varam_borrower_v1.json) | customer | en, hi | [blueprint](ropa/finance/varam_borrower_v1.txt) |
| [`policy/finance/varam_employee_v1.json`](policy/finance/varam_employee_v1.json) | employee | en, hi | [blueprint](ropa/finance/varam_employee_v1.txt) |
| [`policy/health/niramaya_employee_v1.json`](policy/health/niramaya_employee_v1.json) | employee | en, hi | [blueprint](ropa/health/niramaya_employee_v1.txt) |
| [`policy/health/niramaya_patient_v1.json`](policy/health/niramaya_patient_v1.json) | customer | en, kn | [blueprint](ropa/health/niramaya_patient_v1.txt) |
| [`policy/health/thebanyan_helpline_v1.json`](policy/health/thebanyan_helpline_v1.json) | caller, minor caller, reported person | en, ta | [blueprint](ropa/health/thebanyan_helpline_v1.txt) |
| [`policy/health/thebanyan_patient_v1.json`](policy/health/thebanyan_patient_v1.json) | beneficiary | en, ta, hi | [blueprint](ropa/health/thebanyan_patient_v1.txt) |
| [`policy/media/thirai24_user_v1.json`](policy/media/thirai24_user_v1.json) | registered user, anonymous visitor, premium subscriber, newsletter subscriber | en, ta, hi, te | [blueprint](ropa/media/thirai24_user_v1.txt) |
| [`policy/retail/apna_mart_customer_v1.json`](policy/retail/apna_mart_customer_v1.json) | customer | en, hi | [blueprint](ropa/retail/apna_mart_customer_v1.txt) |
| [`policy/social/tsi_digital_hub_member_v1.json`](policy/social/tsi_digital_hub_member_v1.json) | data principal | en, ta, hi | [blueprint](ropa/social/tsi_digital_hub_member_v1.txt) |
| [`policy/website/website_customer_v1.json`](policy/website/website_customer_v1.json) | customer | en | [blueprint](ropa/website/website_customer_v1.txt) |
| [`policy/website/website_visitor_v1.json`](policy/website/website_visitor_v1.json) | online visitor | en, hi | [blueprint](ropa/website/website_visitor_v1.txt) |

## Legal basis: not legally reviewed

Every purpose in the sample policies names its legal basis (`legal_basis_type`). A purpose not based on consent also names its DPDP Act s.7 clause (`legitimate_use_clause`) and why it applies (`legitimate_use_justification`). The blueprints record the same decisions in their `LEGAL BASIS BY PURPOSE` section.

These bases, clauses and reasons are samples. Counsel has not reviewed them. They show how to record a decision, not which decision is right for an organisation. Have your own counsel confirm the basis of each purpose before you rely on it. The [Implementation Guide](../docs/guides/implementation-guide.md#step-3-legal-basis-for-each-purpose-consent-or-s7) explains how to choose and record a basis, and what the CMS does with it.

The Hindi, Tamil, Telugu and Kannada texts also need a native speaker's review.

Every sample policy passes the checks a new version must meet on upload (`ExamplePoliciesTest`).
