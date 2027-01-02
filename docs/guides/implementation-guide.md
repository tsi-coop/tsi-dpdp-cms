# TSI DPDP CMS Implementation Guide

Document version: 1.3
Target compliance: Digital Personal Data Protection (DPDP) Act, 2023 (India)
Audience: DPOs, Data Stewards, and the engineers who set up policies with them. It does not cover infrastructure.

Related guides:

- [DPO and Admin Guide](dpo-admin-guide.md). Setting up organisations, testing your policy, and running the CMS day to day.
- [Production Deployment Guide](production-deployment-guide.md). For system administrators making a Docker or Binary install safe before go-live.
- [System Integration Guide](system-integration-guide.md). For developers who call the client API to record consent and check processing.
- [Webhook Integration Guide](webhook-integration-guide.md). For developers who connect the CMS's notification, purge and OTP webhooks to other systems.
- [Client Polling Integration Guide](polling-integration-guide.md). The reliable alternative to webhooks, for the same notifications and purges.

---

## 1. Introduction & Architecture Overview

The TSI DPDP Consent Management System (CMS) enforces rules while your systems run. It is not where your data is stored. It decides whether an application may collect, read, share or delete personal data, based on the person's consent and the law.

So the CMS does not know by itself what data your organisation holds, who owns it, or why it is collected. Your compliance and engineering teams tell it, in two steps:

1. The Data Protection Officer (DPO), or a Data Steward, finds and writes down the requirements in a plain-text Record of Processing Activities (a `.txt` RoPA blueprint).
2. The engineering team turns that blueprint into a checked configuration file (`.json`) that the CMS enforces.

---

## 2. Data Discovery & RoPA Cataloging

### Step 1: The App-by-App Questionnaire

The DPO or Data Steward sends the questionnaire below to every engineering lead, product manager and business owner. Fill in one form for each application or separate service that touches customer or employee data.

```
+-----------------------------+   Completes Questionnaire   +-----------------------------+
|  Product / Engineering Lead | --------------------------> |  Data Protection Officer    |
|  (Audits App Code & Schema) |                             |    (Reviews Compliance)     |
+-----------------------------+                             +-----------------------------+
```

---

#### DPDP Privacy Governance: Application Data Discovery Questionnaire

*Fill in one form for each application, service or separate processing activity you own. The answers set the starting point for compliance.*

Part 1: Administrative & System Metadata

| Field | Response |
|---|---|
| 1.1 Application / System Name | __________ |
| 1.2 Sector / Business Unit | __________ |
| 1.3 Product Owner / Lead Engineer | __________ |
| 1.4 Main Business Function (e.g. User Login, Loan Disbursal, Patient Registration) | __________ |

Part 2: Personal Data Inventory (Data Categories)

Tick every kind of data this application collects, processes or stores. For each one, give the exact database table and column names.

| Data Category | Processed? (Y/N) | Database Table & Column Name(s) |
|---|---|---|
| Primary Identity (Legal Name, Father's Name, Passport-size Photo) | | |
| Government Identifiers (Aadhaar, PAN Card, Voter ID) | | |
| Contact Details (Mobile, Email, Other Numbers) | | |
| Financial / Transaction (Bank Account No, IFSC, Credit Score, Income) | | |
| Location (Live GPS, IP Address) | | |
| Device Details (IMEI, Device ID, OS Version) | | |

Part 3: Purposes & Legal Basis

- 3.1 Main purposes (e.g. "KYC & Identity Verification", "Credit Assessment & Scoring", "Promotional Offers"): __________
- 3.2 Is this processing needed to deliver the core service?
  - [ ] Yes (refusing it or erasing it breaks the application or ends the service)
  - [ ] No (optional, promotional or a secondary feature)
- 3.3 Legal basis under the DPDP Act?
  - [ ] The person's consent (Section 6)
  - [ ] A legitimate use, including employment (Section 7)
  - [ ] A legal or regulatory duty (e.g. RBI Master Directions, PMLA)

Part 4: Data Flow & Sharing With Others

- 4.1 Does this application send personal data to outside APIs, vendors, cloud providers or sub-processors? [ ] Yes [ ] No
- 4.2 If yes, list the processors:

| Vendor | Country | Data Shared | Purpose |
|---|---|---|---|
| | | | |
| | | | |

Part 5: Retention & Deletion

*Answer 5.1 and 5.2 separately for each purpose in Part 3. Retention can differ per purpose, for example legal financial records versus marketing based on consent.*

- 5.1 When do you stop needing the data (the trigger event)?
  - [ ] As soon as the transaction ends
  - [ ] When the account or relationship is closed
  - [ ] Other: __________
- 5.2 Does a law say how long you must keep it?
  - [ ] No (delete once the purpose is done)
  - [ ] Yes: keep ____ [Days / Months / Years] after the trigger, because of: __________

---

### Step 2: Drafting the DPO's Master RoPA Baseline (`.txt`)

Once the questionnaires are in and checked, the DPO combines them into a plain-text RoPA. This is the organisation's Record of Processing Activities, and the plan the engineers build to. It is not edited afterwards.

> About the format. The example below is a sample first draft. The reference files under `examples/ropa/` have grown since. They have a `LEGAL BASIS BY PURPOSE` section and a `RETENTION BY PURPOSE` section, in place of the single retention value and the one legal basis for the whole activity.

```
========================================================================
ROPA REQUIREMENTS DOCUMENT
Activity : varam_borrower_v1
Sector   : Finance / Microlending
Standard : Digital Personal Data Protection Act, 2023 (India)
========================================================================

DESCRIPTION
------------------------------------------------------------------------
ROPA requirements for Varam Microcredit's borrower consent policy.
Covers KYC, credit assessment, loan servicing, and promotional
communications.

COMPLIANCE LIFECYCLE
------------------------------------------------------------------------
  1. DPO defined requirements in this template
  2. Engineer configured policy (varam_borrower_v1)
  3. System auto-derived ROPA draft on publish
  4. DPO verified draft against this template
  5. DPO published (dpo_id auto-recorded)

PROCESSING ACTIVITY
------------------------------------------------------------------------
  Activity Name : varam_borrower_v1
  Legal Basis   : CONSENT
  Purpose       :
    - KYC & Identity Verification
    - Credit Assessment & Scoring
    - Loan Disbursement & Collections
    - Promotional Offers & New Products

DATA SUBJECT CATEGORIES
------------------------------------------------------------------------
  - customer

DATA CATEGORIES  (15 total)
------------------------------------------------------------------------
  full_name              pan_card             masked_aadhaar
  photo                  voter_id             income_details
  bank_statements        existing_loan_info   employment_status
  bank_account_no        ifsc_code            current_location
  contact_number         mobile_number        email_address

SECURITY MEASURES
------------------------------------------------------------------------
AES-256 encryption at rest, TLS 1.3 in transit, CERSAI-compliant data
vaulting, role-based access with MFA.

DATA PROCESSORS  (4 declared)
------------------------------------------------------------------------
  Name      Country   Role                          Contact
  --------- --------- ----------------------------- ---------------------------
  AWS       IN        Cloud Hosting & Storage       aws-india-dpa@amazon.com
  CIBIL     IN        Credit Bureau Enquiry         compliance@cibil.com
  CERSAI    IN        Central Registry Verification helpdesk@cersai.org.in
  Twilio    US        OTP & SMS Delivery            privacy@twilio.com

PURPOSE-PROCESSOR MAPPING
------------------------------------------------------------------------
  Purpose                    Authorised Processors
  -------------------------- ------------------------------
  purpose_kyc_identity       CERSAI
  purpose_credit_scoring     CIBIL
  purpose_loan_servicing     (unrestricted)
  purpose_marketing_offers   Twilio

CROSS-BORDER TRANSFERS
------------------------------------------------------------------------
  Destination   Safeguard                            Processor
  ------------- ------------------------------------ ------------
  US            Standard Contractual Clauses (SCC)   Twilio

RETENTION  (per purpose)
------------------------------------------------------------------------
  Purpose                    Period              Start Event
  -------------------------- ------------------- ------------
  purpose_kyc_identity       2555 days (~7 yrs)  CESSATION
  purpose_credit_scoring     2555 days (~7 yrs)  CESSATION
  purpose_loan_servicing     2555 days (~7 yrs)  CESSATION
  purpose_marketing_offers   730 days  (~2 yrs)  COLLECTION

  Note: KYC, credit and loan-servicing data are financial records held
  for the 7-year statutory period after account cessation. Marketing is
  consent-based: deleted on consent withdrawal, with a 2-year backstop
  from collection (it is NOT tied to loan cessation).

LINKED CONSENT POLICY
------------------------------------------------------------------------
  - varam_borrower_v1

========================================================================
NOTE: This document records the DPO's ROPA requirements before system
configuration. Once the consent policy is published, the system auto-
derives a ROPA draft, which the DPO verifies against this document
before publishing the ROPA entry.
========================================================================
```

> Status of the reference files. The current `varam_borrower_v1.json` has all four purposes, and per-purpose retention that matches this baseline. The legal bases match too. The RoPA now has a `LEGAL BASIS BY PURPOSE` section. The JSON gives every purpose a `legal_basis_type`, plus an s.7 clause and justification where it is not consent. In lifecycle item 4, the DPO should still confirm that the JSON matches the signed RoPA before publishing the RoPA entry.

### Step 3: Legal basis for each purpose (consent or s.7)

Under the DPDP Act, a purpose rests either on consent (s.6) or on one of the legitimate uses in s.7. There is no other ground. Labels such as "Contractual Necessity" or "legitimate interest" come from other laws. The DPO decides the basis of every purpose in the blueprint. Counsel confirms it. The engineer copies it into the policy JSON.

> Not legally reviewed. The questions and examples below help you prepare. They are not legal advice, and the clause labels are short forms of s.7. Have your own counsel confirm each basis before you rely on it.

Choosing the basis. Ask these in order and stop at the first yes:

| Question | Basis | `legal_basis_type` | Clause |
|---|---|---|---|
| Is it required by a law, a court order or a State function? | Legal obligation | `legal_obligation` | 7(b), 7(c), 7(d) or 7(e) |
| Is it for employment, or to protect the employer from loss or liability? | Legitimate use | `legitimate_use` | 7(i) |
| Is it a medical emergency, an epidemic or a disaster? | Legitimate use | `legitimate_use` | 7(f), 7(g) or 7(h) |
| Did the person give the data themselves for this exact purpose, and not object? | Legitimate use (narrow: always ask counsel) | `legitimate_use` | 7(a) |
| None of these | Consent. "We need it to provide the service" is not a ground by itself: use consent with `is_mandatory_for_service: true` | `consent` | none |

In the blueprint (`.txt`). Record the decision for each purpose in the `LEGAL BASIS BY PURPOSE` section, with a line for counsel's review:

```
LEGAL BASIS BY PURPOSE
------------------------------------------------------------------------
  purpose_kyc_identity
    Basis         : LEGAL OBLIGATION
    s.7 clause    : 7(d)
    Justification : KYC records and reporting to FIU-IND under the PMLA and the RBI KYC Directions.

  purpose_credit_scoring
    Basis         : CONSENT (mandatory for the loan)

  Counsel review : [NAME, DATE]
```

In the policy JSON. Each purpose has a `legal_basis_type`. A purpose not based on consent also has `legitimate_use_clause` and `legitimate_use_justification`. See the example in [section 3](#step-2-schema-translation-compiling-varam_borrower_v1json).

What the CMS does with it:

1. Upload and send for review. The version is refused if:
   - a purpose has no type;
   - a purpose not based on consent has no clause, or an unknown one;
   - a consent purpose gives a clause;
   - the type or clause differs between languages.

   A missing justification only shows a warning.
2. RoPA draft. Each activity carries the basis, the clause and the justification. The DPO checks them against the blueprint before approving.
3. Go-live. The audit log gets one `LEGAL_BASIS_CHANGED` entry for each purpose whose type or clause differs from the version it replaces.
4. Day to day. The consent widget shows purposes not based on consent "for your information", with no choice. `validate_consent` answers `NOT_CONSENT_BASED` for them. An integrating system must read that as "allowed on another basis", not "no consent". Withdrawing and asking again do not touch them. Retention follows the policy.
5. Erasure. An erasure request raises purge requests for every consented purpose and every `7(a)` purpose. The right to erasure covers data the person gave of their own accord (DPDP s.12(1)). Purposes on the other clauses (7(b) to 7(i), and `legal_obligation`) are left alone. So choosing 7(a) has a result: the Apps linked to that purpose will be asked to erase its data, and must say why if they keep it. See [Executing the Standardized Deletion Interface](#4-executing-the-standardized-deletion-interface).
6. Register. In DPO console -> RoPA, the legal basis filter Not consent (s.7 register) lists every such activity. It flags those with no justification. Export CSV with that filter gives you the register, with "S.7 Clause" and "Basis Justification" columns.

Approved versions are not checked again. A purpose with no type there still rests on consent, until the next version sets one.

Children: no tracking or targeted advertising (s.9(3)). While you decide the basis, also mark every purpose that tracks, monitors behaviour or targets ads. Set `"child_restricted": true` in every language, and note it in the blueprint (`Children : NOT FOR CHILDREN`).

- Such a purpose must rest on consent.
- Avoid marking a mandatory purpose. A child could then never use the service.
- For a child, the CMS then refuses a "yes" for it, even with a guardian's consent. `validate_consent` answers `RESTRICTED_FOR_CHILD`. The RoPA shows "Not for children".
- The CMS protects only the children your applications declare (`is_minor`, or a guardian check).
- The exemptions the Rules make from s.9(3) are not built yet.

---

## 3. Technical Mapping & JSON Compilation

### Step 1: Map the Data Flow

Before writing the JSON, the engineers find out how personal data really moves through each application. Then the policy reflects what the system does, not guesses. For each application, write down three boundaries:

- Ingress (where data comes in). Which endpoints collect personal data? Is consent checked before any data is processed or stored? No data category should be collected without a matching purpose in the policy.
- Storage (where it rests). Where is each data category kept? Are sensitive IDs (such as PAN or Aadhaar) encrypted or vaulted, not kept in plain tables?
- Egress (where it goes out). Which outside processors receive data, what is sent, and under what safeguard? Every destination must be a processor declared in the policy. Every transfer abroad needs a recorded safeguard.

The result is a simple map: data category → purpose → where it is stored → who receives it. Step 2 puts exactly this into the JSON.

### Step 2: Schema Translation (Compiling `varam_borrower_v1.json`)

The engineers turn the DPO's text blueprint into a JSON file. It has strict data types, text in each language, whole-number retention values, and the structure the CMS checks.

> Retention units. The sample JSON below uses `"DAYS"` with exact day counts, such as `2555` for 7 years. The reference files in `examples/policy/` use `"YEARS"` and `"MONTHS"` with whole numbers, which are easier to read. Both are valid. Use the unit that suits your compliance tools.

```json
{
  "en": {
    "title": "Varam Microcredit - Data & Privacy Policy",
    "introduction": "At Varam Microcredit, we are committed to the secure and transparent processing of your personal and financial data. This policy outlines how we handle your information to provide micro-finance services, in strict compliance with the Digital Personal Data Protection Act (DPDP), 2023.",
    "general_purpose_description": "We process data for KYC Verification, Credit Assessment, Loan Disbursement, Recovery Management, and Regulatory Reporting.",
    "data_processing_purposes": [
      {
        "id": "purpose_kyc_identity",
        "name": "KYC & Identity Verification",
        "description": "To verify your identity and prevent fraud using government-issued identifiers. This is a mandatory regulatory requirement for financial services.",
        "legal_basis": "Legal obligation (PMLA; DPDP Act, s.7(d))",
        "legal_basis_type": "legal_obligation",
        "legitimate_use_clause": "7(d)",
        "legitimate_use_justification": "KYC records and reporting to FIU-IND under the PMLA and the RBI KYC Directions.",
        "data_categories_involved": ["full_name", "pan_card", "masked_aadhaar", "photo", "voter_id"],
        "recipients_or_third_parties": ["CERSAI"],
        "retention_policy": "Statutory retention of 7 years (2555 days) after account closure, per RBI/PMLA norms.",
        "retention_duration_value": 2555,
        "retention_duration_unit": "DAYS",
        "retention_start_event": "CESSATION",
        "is_mandatory_for_service": true,
        "is_sensitive": true
      },
      {
        "id": "purpose_credit_scoring",
        "name": "Credit Assessment & Scoring",
        "description": "To evaluate your creditworthiness and determine loan eligibility based on financial history.",
        "legal_basis": "Consent (DPDP Act, s.6), needed for the loan",
        "legal_basis_type": "consent",
        "data_categories_involved": ["income_details", "bank_statements", "existing_loan_info", "employment_status"],
        "recipients_or_third_parties": ["CIBIL"],
        "retention_policy": "Retained for 7 years (2555 days) after account closure for audit and regulatory record-keeping.",
        "retention_duration_value": 2555,
        "retention_duration_unit": "DAYS",
        "retention_start_event": "CESSATION",
        "is_mandatory_for_service": true,
        "is_sensitive": false
      },
      {
        "id": "purpose_loan_servicing",
        "name": "Loan Disbursement & Collections",
        "description": "To transfer funds to your bank account and manage the repayment cycle, including field visits if required.",
        "legal_basis": "Consent (DPDP Act, s.6), needed for the loan",
        "legal_basis_type": "consent",
        "data_categories_involved": ["bank_account_no", "ifsc_code", "current_location", "contact_number"],
        "recipients_or_third_parties": [],
        "retention_policy": "Retained for 7 years (2555 days) after loan closure for financial record-keeping.",
        "retention_duration_value": 2555,
        "retention_duration_unit": "DAYS",
        "retention_start_event": "CESSATION",
        "is_mandatory_for_service": true,
        "is_sensitive": false
      },
      {
        "id": "purpose_marketing_offers",
        "name": "Promotional Offers & New Products",
        "description": "To inform you about new loan products, insurance top-ups, and financial literacy programs.",
        "legal_basis": "Consent (DPDP Act, s.6)",
        "legal_basis_type": "consent",
        "data_categories_involved": ["mobile_number", "email_address"],
        "recipients_or_third_parties": ["Twilio"],
        "retention_policy": "Deleted on consent withdrawal; 2-year (730-day) backstop from collection. Not tied to loan cessation.",
        "retention_duration_value": 730,
        "retention_duration_unit": "DAYS",
        "retention_start_event": "COLLECTION",
        "is_mandatory_for_service": false,
        "is_sensitive": false
      }
    ],
    "data_categories_details": [
      { "id": "full_name",          "name": "Full Name",                   "description": "Legal name as on government-issued ID, used for KYC and loan documentation." },
      { "id": "pan_card",           "name": "PAN Number",                  "description": "Used for credit bureau checks and income verification." },
      { "id": "masked_aadhaar",     "name": "Masked Aadhaar",              "description": "Identity proof with Aadhaar number partially hidden for security." },
      { "id": "photo",              "name": "Photograph",                  "description": "Passport-size photo captured during field KYC for account records." },
      { "id": "voter_id",           "name": "Voter ID",                    "description": "Alternative government-issued identity proof." },
      { "id": "income_details",     "name": "Income Details",              "description": "Salary slips or income certificates used for creditworthiness assessment." },
      { "id": "bank_statements",    "name": "Bank Statements",             "description": "Last 3-6 months of transaction history for credit evaluation." },
      { "id": "existing_loan_info", "name": "Existing Loan Information",   "description": "Active loans and repayment history sourced from credit bureaus." },
      { "id": "employment_status",  "name": "Employment Status",           "description": "Current occupation and employer details for repayment capacity assessment." },
      { "id": "bank_account_no",    "name": "Bank Account Details",        "description": "Account number and IFSC required for automated loan disbursement." },
      { "id": "ifsc_code",          "name": "IFSC Code",                   "description": "Bank branch identifier required for NEFT/RTGS disbursement." },
      { "id": "current_location",   "name": "Current Location",            "description": "Residential address for field visit coordination and loan delivery." },
      { "id": "contact_number",     "name": "Contact Number",              "description": "Mobile number for EMI reminders and collections communication." },
      { "id": "mobile_number",      "name": "Mobile Number",               "description": "Primary contact used for OTP and promotional communications." },
      { "id": "email_address",      "name": "Email Address",               "description": "Secondary channel for loan account statements and offer notifications." }
    ],
    "data_subject_categories": ["customer"],
    "security_measures": "AES-256 encryption at rest, TLS 1.3 in transit, CERSAI-compliant data vaulting, role-based access with MFA.",
    "processors": [
      { "name": "AWS",    "country": "IN", "role": "Cloud Hosting & Storage",        "contact": "aws-india-dpa@amazon.com" },
      { "name": "CIBIL",  "country": "IN", "role": "Credit Bureau Enquiry",          "contact": "compliance@cibil.com" },
      { "name": "CERSAI", "country": "IN", "role": "Central Registry Verification",  "contact": "helpdesk@cersai.org.in" },
      { "name": "Twilio", "country": "US", "role": "OTP & SMS Delivery",             "contact": "privacy@twilio.com" }
    ],
    "cross_border_transfers": [
      { "destination_country": "US", "safeguard": "Standard Contractual Clauses (SCC)", "processor": "Twilio" }
    ],
    "data_principal_rights_summary": "Under the DPDP Act 2023, you have the right to access your loan data, correct inaccuracies, withdraw consent for marketing, and request data erasure after all statutory and financial obligations are met.",
    "grievance_redressal_info": "For concerns, contact our Nodal Officer / DPO at: Email: compliance@varamcredit.in | Phone: +91 44 2233 4455 | Address: 10, Artha Towers, Mount Road, Chennai, Tamil Nadu.",
    "buttons": {
      "accept_all": "I Agree to Terms & Continue",
      "reject_all_non_essential": "Decline Optional Processing",
      "manage_preferences": "Customize My Privacy",
      "save_preferences": "Confirm Choices"
    },
    "links": {
      "full_privacy_policy_text": "Detailed Fintech Privacy Policy",
      "full_privacy_policy_url": "https://varamcredit.in/privacy",
      "terms_of_service_text": "Loan Agreement Terms",
      "terms_of_service_url": "https://varamcredit.in/terms",
      "withdraw_consent_url": "https://varamcredit.in/privacy/consents"
    },
    "important_note": "Financial data and KYC documents are protected with banking-grade encryption. Core data required for loan processing and statutory reporting cannot be withdrawn while a loan is active.",
    "withdrawal_info": "You can withdraw your consent at any time, as easily as you gave it: use the link given here, or write to the contact given for grievances. Withdrawing does not affect processing done before it.",
    "board_complaint_info": "If you are not satisfied with how we resolve your grievance, you may complain to the Data Protection Board of India, in the manner the Board publishes."
  }
}
```

> What the notice must say (DPDP s.5(1), s.8(9), Rules r.3(c) and r.9). Each language block needs four things:
>
> - `withdrawal_info`: how to withdraw consent, as easily as it was given;
> - `links.withdraw_consent_url`: the page where it is done, such as your App's settings, the CMS rights dashboard, or the website's preference centre. The same address in every language;
> - `board_complaint_info`: that the person may complain to the Data Protection Board, and how;
> - `grievance_redressal_info`: the business contact of your DPO, or of the person who answers questions about personal data. Give an email address or a phone number. Without one, the upload shows a warning.
>
> A draft without them is saved with a warning. The version cannot be sent for review until every language has all four. Versions approved earlier are not checked again. The CMS checks that the texts are there, not that they are true. The link must work, and withdrawing must really be as easy as consenting.
>
> Where they are shown. The widget shows all of them. The rights dashboard shows the DPO contact on its Grievances and My Rights tabs, and the Board statement on Grievances. Replies to grievances and rights requests carry the contact as `dpo_contact`. Your own screens should show the texts wherever you ask for consent.
>
> Notifications. The CMS does not add the DPO contact to notification texts. Each reply to a person who uses their rights must give it, so add it yourself. Go to Settings -> Notification Messages and put the contact in each grievance and rights request message.

> About the legal basis fields. `legal_basis_type` drives what the CMS does. `legal_basis` is only the text people read. Every purpose of a new version needs a type. A `legitimate_use` or `legal_obligation` purpose also needs its `legitimate_use_clause`, one of `7(a)` to `7(i)`. Without these, the version cannot be sent for review. `legitimate_use_justification` is strongly expected; without it, the upload shows a warning. Credit scoring and loan servicing are consent purposes marked mandatory for the service. The DPDP Act has no contractual-necessity ground, and s.7(b) is about the State. See [Legal basis for each purpose](#step-3-legal-basis-for-each-purpose-consent-or-s7). The bases in this guide and in `examples/` have not been legally reviewed.

> Status of the reference files. All 15 data categories map to a purpose, and per-purpose retention matches the RoPA baseline. The legal basis fields match too. `examples/policy/finance/varam_borrower_v1.json` gives every purpose a `legal_basis_type`, with an s.7 clause and justification where it is not consent. The RoPA has the same decisions in its `LEGAL BASIS BY PURPOSE` section.

### Step 3: Policy file fields and upload rules

The file you upload has one block for each language, such as `en` and `hi`. It must follow the `policy_content` part of [create_policy.jschema](../../web/WEB-INF/validator/create_policy.jschema). The samples in [`examples/policy`](../../examples/policy/) are a good start.

Each language block:

| Field | Required | What it holds |
|---|---|---|
| `language` | Yes | The language code, such as `en` or `hi`. |
| `title` | Yes | The notice title. |
| `data_processing_purposes` | Yes | One entry for each purpose. See the next table. |
| `data_categories_details` | Yes | Each kind of data: `id`, `name` and, if you like, `description`. |
| `security_measures` | Yes | A short summary of your controls. |
| `data_subject_categories` | To publish | The persona the notice is for, such as `customer` or `online_visitor`. |
| `processors` | No | Each processor: `name`, `country`, `role` and, if you like, `contact`. |
| `cross_border_transfers` | No | Each transfer: `destination_country`, `safeguard` and, if you like, `processor`. |
| `withdrawal_info`, `board_complaint_info`, `grievance_redressal_info`, `links.withdraw_consent_url` | To publish | What the notice must say. See Step 2. |
| `introduction`, `general_purpose_description` | No | Text shown with the notice. |
| `widget_labels` | No | Your own button and label texts for the website widget. |

Each purpose:

| Field | Required | What it holds |
|---|---|---|
| `id` | Yes | A fixed name, such as `customer_analytics`. Your application uses it. |
| `name`, `description` | Yes | What the person reads. |
| `legal_basis_type` | Yes | `consent`, `legitimate_use` or `legal_obligation`. |
| `legal_basis` | Yes | The basis in words. People read it. The CMS does not act on it. |
| `legitimate_use_clause` | If not consent | The s.7 clause, `7(a)` to `7(i)`. |
| `legitimate_use_justification` | No | Why the clause applies. A warning is shown without it. |
| `data_categories_involved` | Yes | The `id`s from `data_categories_details`. |
| `recipients_or_third_parties` | Yes | Names of processors. Use `[]` for none. |
| `retention_policy` | Yes | The retention rule in words. |
| `retention_duration_value` | Yes | A whole number, 1 or more. |
| `retention_duration_unit` | Yes | `YEARS`, `MONTHS` or `DAYS`. Shorter units count as at least one day. |
| `retention_start_event` | Yes | `COLLECTION` or `CESSATION` (when consent is withdrawn). |
| `is_mandatory_for_service` | Yes | `true` if the service cannot be given without it. It is shown as required, with no switch. |
| `is_sensitive` | Yes | `true` or `false`. Recorded for your own use. |
| `child_restricted` | No | `true` for tracking, behavioural monitoring or targeted advertising. Never allowed for a child. |

Rules beyond the schema. The upload is refused if:

- two purposes have the same `id`;
- the languages do not have the same purpose `id`s;
- a purpose has no `legal_basis_type`, or it differs between languages;
- a purpose not based on consent has no s.7 clause, or a consent purpose has one;
- a `child_restricted` purpose is not based on consent;
- `widget_labels` holds a label the CMS does not know.

The file is saved as a draft, but not sent for review, if:

- a language is missing one of the four things the notice must say;
- the withdrawal link is not a web address, or differs between languages;
- a persona is not on your list under Settings, Personas;
- `online_visitor` or `offline_visitor` is named with another persona;
- another policy already uses the persona;
- another live policy already uses one of the purpose `id`s.

Not checked. Check these yourself:

- each `id` in `data_categories_involved` is in `data_categories_details`;
- each name in `recipients_or_third_parties` is in `processors`.

---

## 4. Pre-Production Risk Operations

### Step 1: Document-Based DPIAs

Product owners and engineers complete a Data Protection Impact Assessment (DPIA) for any change that adds endpoints or collects more data fields.

```
+--------------------------------------------------------------------------+
|               DATA PROTECTION IMPACT ASSESSMENT (DPIA)                   |
|  Document Ref: DPIA-2026-VARAM_BORROWER_V1                               |
+--------------------------------------------------------------------------+

1. SYSTEM COMPLIANCE REVIEW:
   [x] All 15 captured data fields have explicit text matches in the active
       data classification sheet.
   [x] No data items are collected without a directly associated
       operational purpose.

2. LEAKAGE & ENCRYPTION CONTROLS AUDIT:
   - Data elements exposed via internal log aggregators? (No)
   - Dynamic masking on backend administrative portals? (Yes)
   - Raw identifiers transmitted over unencrypted HTTP? (No)

3. TRANS-BORDER GEOGRAPHY COMPLIANCE:
   - Any vendor routing customer payloads outside India? (Yes)
   - Vendor Context: Twilio SMS API processes in the US.
   - Statutory Control: SCCs signed, verified, and archived in the
     corporate compliance repository.

4. SYSTEM AUTHORIZATION DISPOSITION:
   [x] APPROVED   [ ] CONDITIONAL   [ ] REJECTED

   DPO Signature: Amit Sharma                          Date: June 2, 2026
```

> Note: DPIA item 1 says every field maps to a purpose. With `purpose_loan_servicing` in place, all 15 categories in `varam_borrower_v1.json` are mapped, so this holds.

### Step 2: Manual Vendor Privacy Verification

There is no vendor dashboard. The DPO reviews outside processors by email:

- DPA signed first. Before an outside API is connected, legal signs a Data Processing Agreement (DPA) with terms that match the DPDP Act.
- Security checked. The vendor states its security standing, for example with ISO 27001 or SOC 2 Type II certificates.
- Contracts filed. Contracts go in a secure company folder, as proof if the Data Protection Board (DPB) audits.

### Step 3: Third-Party Data Flows in Illustrative Features

The tour's Voice Consent Gateway (`web/tour/voice-based-consent.html`) is a demonstration, not a production integration. Its data flow to a third party should still be disclosed:

- What goes to Sarvam AI: only the notice or purpose text being read aloud, for example "We collect your phone number for loan servicing". It goes to Sarvam AI's Text-to-Speech API, with the language and voice settings, to make the audio the person hears.
- What does not go to Sarvam AI: the person's spoken "yes" or "I agree". The browser's own Web Speech API (`SpeechRecognition`) captures and transcribes it on the device. It is never sent to Sarvam AI.
- Demonstration only. A production system that uses a real speech vendor to collect consent must put that vendor through the checks in Step 2 (DPA, security, filing) before it handles real people's data.

---

## 5. Policy Publishing & Data Lifecycle Execution

### 1. Policy Creation and Publishing via the DPO Console

You load the finished JSON in the DPO Console. Policies cannot be created or published through the API yet.

Step 1: upload. Sign in to the DPO Console, go to Policies and choose Create New Policy. Enter the Policy ID and a Version, upload the JSON and click Next.

- A file that breaks the [policy schema](../../web/WEB-INF/validator/create_policy.jschema) or a CMS rule is refused, with the reason.
- An accepted file goes for review (`UNDER_REVIEW`). The CMS builds draft RoPA entries from it.
- If it cannot be sent for review, it stays a `DRAFT`. Correct it with Edit.

The version is required. It is numbers separated by dots, at most 10 characters, such as `1.0` or `2.1.3`. Every consent is stamped with the version live at the time, and the evidence certificate shows it. So choose it with care, and move it on (`1.1`, `2.0`) whenever the notice text changes. A version cannot be reused for the same Policy ID. Policies created before this rule got the version `1.0` in the upgrade (see the [Release Notes](../../RELEASE_NOTES.md)).

Step 2: review and publish. Check each RoPA entry against the signed RoPA baseline (lifecycle item 4), then click Publish all. The policy is then `ACTIVE`. To come back later, choose Review ROPA on the policy's row.

- An organisation can have several live policies at once, such as one for customers, one for vendors and one for employees.
- But only one version of each policy can be `ACTIVE` at a time.
- While a new version is under review, the older one stays live.
- When the new version's RoPA entries are published, it goes live and the older one is archived. So a policy always has a live version.

### 2. Activate Apps

Publishing a policy does not let an application use it. The DPO must also activate each App. See [Activate Apps](dpo-admin-guide.md#3-activate-apps).

### 3. UI Notice Synchronization

Once a policy is published, client applications fetch it at login and build their screens from it. The text in each language, the checkboxes, the privacy policy links and the preference settings all match the DPO's checked baseline. The front-end code does not change.

### 4. Executing the Standardized Deletion Interface

This starts when a person asks for erasure, or when the retention clock runs out (for example 2555 days after CESSATION):

```
        (Data Retention Clock Expiry / User Erase Request)
                            |
                            v
              [Data Steward Logs Request Matrix]
                            |
                            v
          [Invokes Standardized Erasure Interface]
                            |
            +---------------+----------------+
            v                                v
   [Database Command (SQL)]        [API Command (Webhook)]
                            |
                            v
              [Generates Immutable Compliance Log]
```

Which purposes an erasure reaches, and when retention runs out, is in the [Compliance Engine Guide](compliance-engine-guide.md).

A purge request asks; it does not delete. Under s.8(7), data may be kept while it is still needed for its purpose, or where a law requires it. Examples are an order not yet delivered, a refund, or tax records of the sale. The steward decides for each request:

1. Check. The Data Steward confirms that no active loan, open order or money still owed rules out the erasure. Data that must be kept is not deleted. Either the App reports it with `update_purge_status`, status `LEGAL_HOLD_APPLIED`, and `details` naming the duty (the DPO sees it; the request stays open). Or the DPO places a legal hold, which puts off the purge. See [Confirming Purge Status](system-integration-guide.md#9-confirming-purge-status).
2. Run the erasure. The steward runs the erasure interface, which does the internal purge:

```sql
DELETE FROM secure_kyc_vault WHERE user_id = 98412;
DELETE FROM users WHERE id = 98412;
```

3. Purge elsewhere. The CMS sends webhooks to the registered processors (such as Twilio, or an outside collections agency) asking them to purge every reference to the user ID.
4. Audit log. The CMS writes a signed confirmation to the audit ledger, which cannot be changed. It is proof, fit for court, that the erasure was done.

---

## 6. Production Infrastructure

Once a policy is published, the system itself must be made safe before it holds real personal data: secrets, a non-root user, disk encryption, a closed network, and backups. That is work for system administrators. The [Production Deployment Guide](production-deployment-guide.md) covers it.

Principal IDs. Decide early which ID your application sends as the person's `user_id`.

- Use an opaque ID from your own system, such as a customer number or a UUID. Not an email address or phone number.
- Put the kind of principal in front: `c-1234` for a customer, `e-2345` for an employee. Then systems with overlapping numbers never share a record.
- A person who is both is two principals.

See [Choosing the principal ID](system-integration-guide.md#choosing-the-principal-id). The Rights Portal is a tool for trying the system. Real people use your own application.

---

## 7. Who Does What

| Task | Who does what |
|---|---|
| Data Discovery | Send questionnaires to engineering leads, and combine the answers by hand. |
| RoPA Mapping | Keep a `.txt` blueprint, matched to the code by hand. |
| DPIA & Risk Ops | Fill in DPIA templates and send them to the DPO to sign. |
| Policy Upload | Format and check the JSON policy file. Create and publish it in the DPO Console. |
| Source Validation | Put `X-API-Key` and `X-API-Secret` in the headers of API calls (checking consent, erasure and so on). |

Settings, testing, breaches, reports and other day-to-day work are in the [DPO and Admin Guide](dpo-admin-guide.md).
