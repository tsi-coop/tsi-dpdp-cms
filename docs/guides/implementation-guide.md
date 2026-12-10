# TSI DPDP CMS Implementation Guide

**Document Version:** 1.0  
**Target Compliance:** Digital Personal Data Protection (DPDP) Act, 2023 (India)
**Audience:** DPOs, Data Stewards, and the engineering team that configures policies with them - not infrastructure setup.

Four related guides cover the technical side of running the system:

- [Production Deployment Guide](production-deployment-guide.md) - for DevOps/system administrators hardening a Docker or Binary install before go-live.
- [System Integration Guide](system-integration-guide.md) - for developers at Data Fiduciaries/Processors calling the client API to capture consent and validate processing.
- [Webhook Integration Guide](webhook-integration-guide.md) - for developers wiring the CMS's notification/purge/OTP webhooks into downstream systems.
- [Client Polling Integration Guide](polling-integration-guide.md) - the reliable, always-available alternative to webhooks for the same notification/purge integrations.

---

## 1. Introduction & Architecture Overview

The TSI DPDP Consent Management System (CMS) is a **runtime enforcement engine**, not a database or storage layer. It acts as the operational gatekeeper that decides whether a business application may legally collect, query, share, or delete personal data based on active user consent and regulatory rules.

Because the engine operates purely at the execution layer, it has no inherent context about what data exists across the enterprise, who owns it, or why it is captured. That context is supplied through a structured configuration process owned by the compliance and engineering teams:

1. The **Data Protection Officer (DPO)** or Data Steward discovers and documents requirements in a plain-text Record of Processing Activities (`.txt` RoPA) blueprint.
2. The **Engineering Team** translates that blueprint into a validated, production-ready configuration schema (`.json`) for runtime enforcement.

---

## 2. Data Discovery & RoPA Cataloging

### Step 1: The App-by-App Questionnaire

The DPO/Data Steward distributes the questionnaire below to every engineering lead, product manager, and business-unit owner. A separate form is completed for every distinct application or standalone microservice that touches customer or employee data.

```
+-----------------------------+   Completes Questionnaire   +-----------------------------+
|  Product / Engineering Lead | --------------------------> |  Data Protection Officer    |
|  (Audits App Code & Schema) |                             |    (Reviews Compliance)     |
+-----------------------------+                             +-----------------------------+
```

---

#### DPDP Privacy Governance: Application Data Discovery Questionnaire

*Instructions: Complete one form per application, microservice, or distinct processing activity under your technical ownership. These inputs establish the corporate compliance baseline.*

**Part 1: Administrative & System Metadata**

| Field | Response |
|---|---|
| 1.1 Application / System Name | __________ |
| 1.2 Sector / Corporate Domain Unit | __________ |
| 1.3 Product Owner / Lead Engineer | __________ |
| 1.4 Primary Business Function (e.g. User Authentication, Loan Disbursal, Patient Registration) | __________ |

**Part 2: Personal Data Inventory (Data Categories)**

Check all data types this application collects, processes, or stores. For every item checked, map the exact database table and column name(s).

| Data Category | Processed? (Y/N) | Database Table & Column Name(s) |
|---|---|---|
| Primary Identity (Legal Name, Father's Name, Passport-size Photo) | | |
| Government Identifiers (Aadhaar, PAN Card, Voter ID) | | |
| Contact Tokens (Mobile, Email, Secondary Numbers) | | |
| Financial / Transaction (Bank Account No, IFSC, Credit Score, Income) | | |
| Location Markers (Live GPS, IP Address) | | |
| Device Artefacts (IMEI, Device ID, OS Version) | | |

**Part 3: Purpose Mapping & Legal Grounding**

- 3.1 Primary processing purposes (e.g. "KYC & Identity Verification", "Credit Assessment & Scoring", "Promotional Offers"): __________
- 3.2 Is this processing mandatory to deliver the core service?
  - [ ] Yes (denial/erasure breaks the application or terminates the service)
  - [ ] No (optional, promotional, or secondary feature)
- 3.3 Legal basis under the DPDP Act?
  - [ ] Explicit Customer Consent (Section 6)
  - [ ] Specified Legitimate Uses incl. Employment (Section 7)
  - [ ] Statutory / Regulatory Obligation (e.g. RBI Master Directions, PMLA)

**Part 4: Data Flow & Third-Party Sharing (Egress)**

- 4.1 Does this application transmit personal data to external APIs, vendors, cloud providers, or sub-processors? [ ] Yes [ ] No
- 4.2 If Yes, list authorized processors:

| Vendor | Country | Data Shared | Purpose |
|---|---|---|---|
| | | | |
| | | | |

**Part 5: Data Retention & Deletion Lifecycle**

*Complete 5.1 and 5.2 separately for each processing purpose declared in Part 3 - retention may differ per purpose (e.g. statutory financial records vs. consent-based marketing).*

- 5.1 When does operational necessity for holding the data expire (the trigger event)?
  - [ ] Immediately after the transaction concludes
  - [ ] On formal closure / termination of the account or user relationship
  - [ ] Other: __________
- 5.2 Is there a statutory minimum retention period?
  - [ ] No statutory minimum (delete on purpose fulfillment)
  - [ ] Yes: retain ____ [Days / Months / Years] post-trigger due to: __________

---

### Step 2: Drafting the DPO's Master RoPA Baseline (`.txt`)

Once questionnaires are collected and verified, the DPO synthesizes them into an immutable plain-text RoPA registry - the corporate Record of Processing Activities and the framework engineers must implement.

> **Note on format:** The example below shows an illustrative initial-draft RoPA. The reference files under `examples/ropa/` in this repository have been evolved to include a `LEGAL BASIS BY PURPOSE` section and `RETENTION BY PURPOSE` section, replacing the earlier single-value retention and activity-level legal basis fields.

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

> **Reconciliation status (current reference files):** The compiled `varam_borrower_v1.json` includes all four purposes and per-purpose retention that matches this baseline. The activity-level `Legal Basis` field and per-purpose legal bases have been reconciled in the current reference files - the RoPA now carries a `LEGAL BASIS BY PURPOSE` section, and the JSON assigns a `legal_basis_type` (and, where it is not consent, an s.7 clause and justification) to every purpose. The DPO's verification step (lifecycle item 4) should confirm that the published JSON matches the signed RoPA before the ROPA entry is published.

### Step 3: Legal basis for each purpose (consent or s.7)

Under the DPDP Act, a purpose is processed either on consent (s.6) or on one of the legitimate uses in s.7. There is no other ground: labels such as "Contractual Necessity" or "legitimate interest" come from other laws. The DPO decides the basis of every purpose in the blueprint, counsel confirms it, and the engineer copies it into the policy JSON.

> **Not legally reviewed.** The questions and examples below help implementers prepare. They are not legal advice, and the clause labels are short forms of s.7. A fiduciary must have its own counsel confirm each basis before relying on it.

**Choosing the basis.** Ask in order and stop at the first yes:

| Question | Basis | `legal_basis_type` | Clause |
|---|---|---|---|
| Is it required by a law, a court order or a State function? | Legal obligation | `legal_obligation` | 7(b), 7(c), 7(d) or 7(e) |
| Is it for employment, or to protect the employer from loss or liability? | Legitimate use | `legitimate_use` | 7(i) |
| Is it a medical emergency, an epidemic or a disaster? | Legitimate use | `legitimate_use` | 7(f), 7(g) or 7(h) |
| Did the person give the data themselves for this exact purpose, and not object? | Legitimate use (narrow: always ask counsel) | `legitimate_use` | 7(a) |
| None of these | Consent. "We need it to provide the service" is not a ground on its own: use consent with `is_mandatory_for_service: true` | `consent` | none |

**In the blueprint (`.txt`).** Record the decision for each purpose in the `LEGAL BASIS BY PURPOSE` section, with a line for counsel's review:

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

**In the policy JSON.** Each purpose carries `legal_basis_type`; a purpose that is not consent-based also carries `legitimate_use_clause` and `legitimate_use_justification` (see the example in [section 3](#step-2-schema-translation-compiling-varam_borrower_v1json)).

**What the CMS does with it.**

1. **Upload and send for review:** the version is refused if a purpose has no type, a non-consent purpose has no clause or an unknown one, a consent purpose gives a clause, or the type or clause differs between languages. A missing justification is shown as a warning and does not stop the version.
2. **RoPA draft:** each activity carries the basis, the clause and the justification. The DPO checks them against the blueprint before approving.
3. **Go-live:** one `LEGAL_BASIS_CHANGED` audit event for each purpose whose type or clause differs from the version it replaces.
4. **Day to day:** the consent widget shows non-consent purposes "for your information", with no choice; `validate_consent` answers `NOT_CONSENT_BASED` for them, which an integrating system must read as "allowed on another basis", not "no consent". Withdrawal and asking again do not touch them; retention follows the policy.
5. **Erasure:** an erasure request raises purge requests for every consented purpose and every `7(a)` purpose, since the right to erasure covers data the person gave voluntarily (DPDP s.12(1)). Purposes on the other clauses (7(b) to 7(i), and `legal_obligation`) are left alone. So the choice of 7(a) has a consequence: the Apps linked to that purpose will be asked to erase it, and must say why if they keep it (see [Executing the Standardized Deletion Interface](#4-executing-the-standardized-deletion-interface)).
6. **Register:** in **DPO console -> RoPA**, the legal-basis filter **Not consent (s.7 register)** lists every such activity, with a flag where the justification is missing. **Export CSV** with that filter is the register (it adds "S.7 Clause" and "Basis Justification" columns).

Approved versions are not checked again: a purpose with no type there still rests on consent, until the next version sets it.

**Children: no tracking or targeted advertising (s.9(3)).** While deciding the basis, also mark every purpose that tracks, behaviourally monitors or targets advertising with `"child_restricted": true`, in every language, and note it in the blueprint (`Children : NOT FOR CHILDREN`). Such a purpose must rest on consent; avoid marking a mandatory one, since a child could then never use the service. For a child the CMS then refuses a "yes" for it, even with a guardian's consent, `validate_consent` answers `RESTRICTED_FOR_CHILD`, and the RoPA shows "Not for children". The CMS protects only children your applications declare (`is_minor` or a guardian verification). The exemptions the Rules make from s.9(3) are not modelled yet.

---

## 3. Technical Mapping & JSON Compilation

### Step 1: Map the Data Flow

Before compiling the schema, the engineering team establishes how personal data actually moves through each application, so the policy reflects real behaviour rather than assumptions. For every application, document three boundaries:

- **Ingress (capture)** - identify which endpoints collect personal data, and confirm a consent check is invoked before any data is processed or stored. No data category should be captured without a matching purpose in the policy.
- **Storage (at rest)** - record where each data category is persisted, and confirm that sensitive identifiers (e.g. PAN, Aadhaar) are encrypted or vaulted rather than held in plain tables.
- **Egress (departure)** - list which external processors receive data, what is sent, and under what safeguard. Every egress destination must correspond to a declared processor in the policy, and any cross-border flow to a recorded transfer safeguard.

The deliverable from this step is a plain mapping - data category → purpose → storage location → recipients - which is exactly what the schema in Step 2 encodes.

### Step 2: Schema Translation (Compiling `varam_borrower_v1.json`)

The engineering team converts the DPO's text blueprint into a structured JSON file with strict data types, localized language pairs, integer retention values, and the validation schema required by the CMS parser.

> **Retention unit note:** The illustrative JSON below uses `"DAYS"` with explicit day counts for precision (e.g. `2555` for 7 years). The actual reference files in `examples/policy/` use `"YEARS"` and `"MONTHS"` with integer values for readability. Both representations are valid; choose the unit that best suits your compliance tooling.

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

> **What the notice must say (DPDP s.5(1), Rules r.3(c)).** Each language block needs `withdrawal_info` (how to withdraw consent, as easily as it was given), `links.withdraw_consent_url` (the page where it is done: your App's settings, the CMS rights dashboard, or the website's preference centre; the same address in every language) and `board_complaint_info` (that the principal may complain to the Data Protection Board, and how). A draft without them is saved with a warning; the version cannot be sent for review until every language has all three. Versions approved earlier are not checked again. The CMS checks that they are there, not that they are true: the link must work, and withdrawing must really be as easy as consenting. The widget shows both; the rights dashboard shows the Board statement on its grievance tab; your own screens should show both wherever you ask for consent.

> **Legal basis note:** `legal_basis_type` drives behaviour; `legal_basis` is only the text people read. Every purpose of a new version needs a type, and a `legitimate_use` or `legal_obligation` purpose needs its `legitimate_use_clause` (one of `7(a)` to `7(i)`), or the version cannot be sent for review. `legitimate_use_justification` is strongly expected; without it the upload shows a warning. Credit scoring and loan servicing are consent purposes marked mandatory for the service: the DPDP Act has no contractual-necessity ground, and s.7(b) concerns the State. See [Legal basis for each purpose](#step-3-legal-basis-for-each-purpose-consent-or-s7). The bases in this guide and in `examples/` have **not been legally reviewed**.

> **Reconciliation status (current reference files):** All 15 data categories map to a purpose, and per-purpose retention matches the RoPA baseline. The legal basis fields have been reconciled in the reference files - the JSON in `examples/policy/finance/varam_borrower_v1.json` gives every purpose a `legal_basis_type` (with an s.7 clause and justification where it is not consent), and the corresponding RoPA carries the same decisions in its `LEGAL BASIS BY PURPOSE` section.

---

## 4. Pre-Production Risk Operations

### Step 1: Document-Based DPIAs

Product owners and engineers complete a Data Protection Impact Assessment (DPIA) for any change that introduces new endpoints or captures additional data fields.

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

> **Note:** DPIA item 1 asserts every field maps to a purpose. With `purpose_loan_servicing` present, all 15 categories are mapped in `varam_borrower_v1.json`, so this assertion holds.

### Step 2: Manual Vendor Privacy Verification

With no vendor dashboard, the DPO runs email-driven compliance reviews for third-party processors:

- **Mandatory DPA signatures** - before an external API is integrated, legal must sign a Data Processing Agreement (DPA) with provisions matching the DPDP Act.
- **Access security verification** - the vendor must declare its security posture (e.g. ISO 27001 or SOC 2 Type II audit certificates).
- **Repository logging** - contracts are filed in a secure corporate directory as legal proof of compliance in the event of a Data Protection Board (DPB) audit.

### Step 3: Third-Party Data Flows in Illustrative Features

The evaluator tour's Voice Consent Gateway (`web/tour/voice-based-consent.html`) is an illustrative feature, not a production integration, but its data flow to a third party should still be disclosed:

- **What is sent to Sarvam AI:** only the notice/purpose text being read aloud (e.g. "We collect your phone number for loan servicing") is sent to Sarvam AI's Text-to-Speech API, along with the target language and speaker settings, to synthesize the audio played to the data principal.
- **What is not sent to Sarvam AI:** the data principal's spoken affirmation ("yes" / "I agree" / etc.) is captured and transcribed entirely client-side, using the browser's built-in Web Speech API (`SpeechRecognition`). It is never transmitted to Sarvam AI.
- **Illustrative only:** this flow exists to demonstrate the voice-consent concept in the tour. A production deployment that wires up a real TTS/STT vendor for consent collection must run it through the same vendor verification process as Step 2 above (DPA, security posture, repository logging) before handling real data principal data.

---

## 5. Policy Publishing & Data Lifecycle Execution

### 1. Policy Creation and Publishing via the DPO Console

The finalized JSON schema is loaded into the system through the DPO Console UI. API-based policy creation and publishing are not currently supported.

**Step A - Create (DRAFT):** Log in to the DPO Console, navigate to **Policies**, and use the policy editor to enter the **Policy ID** and a **Version**, and upload the compiled JSON content. The system saves the entry in `DRAFT` status pending review.

The version is mandatory - numbers separated by dots, at most 10 characters (for example `1.0` or `2.1.3`). Every consent a principal gives is stamped with the version that was active at the time, and that version appears in the evidence certificate, so choose it deliberately and move it forward (`1.1`, `2.0`) whenever the notice text changes. A version cannot be reused for the same Policy ID. Policies created before this was enforced were given the version `1.0` by the upgrade (see [Release Notes](../../RELEASE_NOTES.md)).

**Step B - Publish (DRAFT → ACTIVE):** After the DPO verifies the draft against the signed RoPA baseline (compliance lifecycle item 4), they click **Publish** in the console. A fiduciary can have multiple policies active simultaneously (e.g. a customer policy, a vendor policy, an employee policy). However, only one version of any given policy can be `ACTIVE` at a time; publishing a new version while the previous one is active sends the new one for review (`UNDER_REVIEW`) and the previous version stays live meanwhile. When the new version's RoPA entries are approved it goes live and the previous version is archived, so a policy is never without a live version.

### 2. Activate Apps and Set Up the Website Widget

Publishing a policy does not let an application use it. Before any integration goes live, the DPO completes these steps in the console ([System Integration Guide](system-integration-guide.md#the-dpo-activates-your-app-first)):

1. **Personas.** Under **Settings -> Personas**, check the list. Each policy names its persona and a persona has one live policy. A website notice is a policy of the persona `online_visitor`; a walk-in desk uses `offline_visitor`.
2. **App details.** The platform administrator sets each App's type (website, walk-in desk, mobile or other) and, for a website, its web addresses.
3. **Activate.** Under **Apps**, the DPO activates each App. Until then every call with its key is refused. A website App has two separate switches: its hosted widget and its own banner behind the web team's backend (which switches on its API key). **Apps -> Manage** opens a first screen offering both, each with its own steps and its own Deactivate. Use either or both, and change over whenever the organisation chooses; a walk-in desk is activated by reviewing the `offline_visitor` policy; a mobile or other App by linking a policy and purposes. Apps already connected before v0.6.2 stay active, marked *not reviewed*, until reviewed.
4. **Hand over.** Give the web team the widget's embed code, or the integrating team the App's API key.

### 3. UI Notice Synchronization

Once published, client applications pull the active configuration on login and render UIs dynamically. Multi-lingual text, checkboxes, privacy-policy URLs, and preference settings match the DPO's verified baseline without front-end code changes.

### 4. Executing the Standardized Deletion Interface

Triggered by a user erasure request or by the retention clock crossing its boundary (e.g. 2555 days post-CESSATION):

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

**Which purposes an erasure reaches.** When a principal asks for erasure, the CMS raises a purge request (`PURGE_INITIATED`, trigger `ErasureRequest`) for each App that validated, collected or is linked to:

- every purpose the principal consented to, including ones withdrawn earlier;
- every purpose resting on `7(a)`, data the principal gave voluntarily (for example the delivery address given to place an order). The right to erasure covers it (DPDP s.12(1)), though the principal never made a choice for it.

Purposes on other s.7 clauses or on a legal obligation get no purge request: the basis that allows the processing does not end with the request. A purpose with no linked App is recorded for the DPO, so it is not missed.

A purge request asks; it does not delete. Under s.8(7) data may be kept while it is still needed for its purpose or where a law requires it (an undelivered order, a refund, tax records of the sale). The steward decides, per request:

1. **Verification check** - the Data Steward confirms no active loans, open orders or outstanding financial obligations override the erasure request. Data that must be kept is not deleted: the App reports it with `update_purge_status`, status `LEGAL_HOLD_APPLIED` and `details` naming the obligation (the DPO sees it; the request stays open), or the DPO places a legal hold, which defers the purge. See [Confirming Purge Status](system-integration-guide.md#9-confirming-purge-status).
2. **Interface invocation** - the steward runs the erasure interface, which executes the internal purge:

```sql
DELETE FROM secure_kyc_vault WHERE user_id = 98412;
DELETE FROM users WHERE id = 98412;
```

3. **Downstream purge** - the CMS fires outbound webhooks to registered processors (e.g. Twilio, external collections) ordering them to purge all references to the user ID.
4. **Audit log** - the CMS writes a cryptographically signed, immutable confirmation to the compliance ledger as court-ready proof that erasure was fulfilled.

---

## 6. Data Export & Extraction

Beyond the JSON client API (covered in the [System Integration Guide](system-integration-guide.md)), the console exposes bulk, non-proprietary export paths for compliance record-keeping and reporting. All are CSV (`text/csv`), so they open directly in any spreadsheet tool without vendor lock-in.

### RoPA Register Export

`POST /api/v1/console/ropa` with `_func: export_ropa` and a `fiduciary_id` streams the calling Fiduciary's full Record of Processing Activities register as a CSV attachment (`ropa_export.csv`) - activity name, purpose, legal basis, s.7 clause, basis justification, data categories, data subject categories, retention period/event, processors, cross-border transfers, security measures, status, version, and live/withdrawn consent counts per entry. This is a synchronous, on-demand download - no job queue involved. An optional `legal_basis` narrows it to one basis; `"legal_basis": "not_consent"` exports the legitimate-use register (every activity not based on consent).

### Background Export Jobs (Reports Console)

Larger extracts run asynchronously through the `Job` service (`_func: create_job` / `list_jobs` / `download_file`), so a large export doesn't block the request:

1. **`create_job`** queues a `job_type: EXPORT` job with a `subtype` naming the dataset and an optional date range. Supported subtypes: `CONSENT`, `PRINCIPAL`, `COMPLIANCE`, `GRIEVANCE`, `AUDIT`, `PARENT_CONSENT`, `ADMIN_LOGS`, `ROPA_REPORT`, `MINOR_GUARDIAN_AUDIT`, `NOTIFICATION_LOG` (one day per export: `start_date` and `end_date` must be the same date).
2. A background worker (`JobManager`) picks up the `PENDING` job, runs the corresponding query, and writes the result to a CSV file on disk (`TSI_EXPORT_PATH`, default `/var/lib/tsi/exports/`).
3. **`list_jobs`** polls job status (`PENDING` -> `COMPLETED`) for the console to show progress.
4. **`download_file`** streams the finished file back as `text/csv` once the job completes. Access is scoped to the caller's own Fiduciary (or `ADMIN`) - a job ID from another tenant returns `403 Forbidden`, and the file path is canonicalized against the export directory to prevent path traversal.

### Auditing Minor Consent (Guardian Reference)

This section covers the DPO's view. For the full picture - what the application must do, what the CMS stores, and the limits - see the [Parental Consent Guide](parental-consent-guide.md).

The CMS does not decide whether a principal is a minor, and it does not stop a consent being recorded without a guardian reference, because the guardian's verification can take days. That is the collecting application's responsibility: when it knows the principal is a minor, it must record the guardian verification (`record_parent_consent`, which is what marks the principal as a minor), and send the resulting `verification_log_id` with `record_consent`, recording consent again with it if the verification arrives later. The application can send `is_minor: true` with the consent so that the CMS refuses it for processing (`validate_consent` returns `GUARDIAN_VERIFICATION_PENDING`) until the guardian is verified. Until the reference is recorded the consent shows as "Missing reference" below: follow it up with the application owner.

What the CMS provides is a way to check afterwards. **DPO Console -> Principals -> Minor Consent Audit** summarises, for every principal flagged `MINOR`, whether each consent record carries a guardian verification reference that belongs to that child:

| Finding | Meaning |
|---|---|
| OK | A reference is present, the verification log is for this child and this fiduciary, and its guardian matches the principal's `guardian_id` |
| Missing reference | The consent has no `verification_log_id` |
| Reference mismatch | The reference points to a log for a different child, a different fiduciary, or a different guardian |

The panel lists the 100 most recent findings and can be limited to active consents. For an auditor, **Reports -> Minor Guardian Audit** exports every consent record of every flagged minor as CSV (findings first), for the consent-date range you choose - pick a wide range for "everything".

What it cannot tell you: it only covers principals an application has flagged as `MINOR` (the default is `ADULT`), it verifies no one's age or identity, and consents given before an application flagged the principal will show as "Missing reference" - review those with the integration owner rather than treating them as automatic violations.

### Breach Notification Deadline

Every breach reported from v0.5.4 onward carries a deadline of **detection time + 72 hours**. The DPO can shorten the window in **Settings -> Breach Notification Deadline** (1 to 72 hours; it cannot be lengthened past the statutory 72). The deadline is fixed when the breach is reported, so changing the setting later only affects new breaches. The clock runs while the incident is `OPEN` and stops the first time the DPO moves it to `CONTAINED` or `RESOLVED` - which is also when the PDF report for the Data Protection Board becomes available. The DPO Dashboard lists open incidents with a countdown and flags any past their deadline as overdue; the Breach page shows the state for every incident (counting, overdue, met, met late). It is a dashboard view only - no emails or push notifications are sent, so the DPO needs to check the Dashboard. Breaches reported before the upgrade are shown as "not tracked" rather than being given a guessed deadline.

### Informing the Data Protection Board

Telling the affected principals and informing the Board are two separate duties with two clocks. For every breach reported in v0.6 or later, the Board deadline is also fixed at report time (detection time plus the same window, 72 hours by default). On the breach page, **Board intimation** records when the Board was informed and the Board's reference (once only; the time cannot be in the future or before detection). The DPO is alerted once when the deadline is within 12 hours and once if it passes without a record, and the DPO Dashboard shows both clocks for each breach. Breaches reported before v0.6 are shown as "not tracked". The **PDF report** can be downloaded at any time, because the Board's detailed report is due within 72 hours and the breach may still be open; an open breach is marked "interim report". Details: [Erasure, retention and breach](../security/erasure-retention-breach.md).

### Bulk CSV Import (Breach Notification)

The reverse direction also exists: the Breach module (`_func` handlers in `Breach.java`) accepts a CSV upload of affected-principal identifiers, queued as a `BREACH_NOTIFY` background job for larger lists than the inline textarea path can handle.

---

## 7. Production Infrastructure

Once a policy is published, the runtime itself needs to be hardened before it holds real personal data in production - secrets management, non-root execution, disk encryption, network isolation, and backups. That is DevOps/system administrator territory, covered in the separate [Production Deployment Guide](production-deployment-guide.md).

**Principal IDs.** Decide early which ID your application sends as the data principal's `user_id`: an opaque ID from your own system (a customer number or UUID), **not** an email address or phone number, prefixed with the kind of principal (`c-1234` customer, `e-2345` employee) so that systems with overlapping numbers never share a record; a person who is both is two principals. See [Choosing the principal ID](system-integration-guide.md#choosing-the-principal-id). The Rights Portal is an evaluation tool for implementers; real data principals use your own application.

---

## 8. Operational Responsibilities Summary

| Operational Capability | Team Responsibility |
|---|---|
| Data Discovery | Distribute questionnaires to engineering leads; consolidate manually. |
| RoPA Mapping | Maintain a `.txt` specification, mapped to code traces by hand. |
| DPIA & Risk Ops | Complete DPIA templates; route to DPO for sign-off. |
| Policy Upload | Format and validate the JSON policy file; create and publish via the DPO Console. |
| Source Validation | Inject `X-API-Key` and `X-API-Secret` into request headers for API calls (consent verification, erasure, etc.). |
| Data Retention | Periodically review the RoPA master list; run scripted erasure APIs. |
| Rights Requests | Handle access and correction requests in **Rights**: assign, act, record the outcome. Set `ACCESS_SLA_DAYS` / `CORRECTION_SLA_DAYS` only once counsel confirms the timelines. See [Access and correction requests](../security/rights-requests.md). |
| Purposes and Withdrawal | Close a purpose that is no longer needed (**ROPA**: Close purpose, then Revise policy to publish a new version without it); write the consequence text of withdrawing each purpose. See [Nominations and purpose lifecycle](../security/nominations-and-purpose-lifecycle.md). |
| Legal Holds | Place and release holds in **Compliance** when a court order or investigation requires data to be kept; every hold has a reason and an end date. |
| Access and Security | Enrol every ADMIN, DPO and AUDITOR in MFA; role and tenant checks are always enforced, so test each role in staging first. See [Access control rollout](../security/access-control-rollout.md) and [Key management](../security/KEY_MANAGEMENT.md). |
