# TSI DPDP CMS Implementation Guide

Document version: 1.1
Target compliance: Digital Personal Data Protection (DPDP) Act, 2023 (India)
Audience: DPOs, Data Stewards, and the engineers who set up policies with them. It does not cover infrastructure.

Four related guides cover the technical side of running the system:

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

Step A - Create (DRAFT). Sign in to the DPO Console and go to Policies. In the policy editor, enter the Policy ID and a Version, and upload the JSON. The system saves it as a `DRAFT` until it is reviewed.

The version is required. It is numbers separated by dots, at most 10 characters, such as `1.0` or `2.1.3`. Every consent is stamped with the version live at the time, and the evidence certificate shows it. So choose it with care, and move it on (`1.1`, `2.0`) whenever the notice text changes. A version cannot be reused for the same Policy ID. Policies created before this rule got the version `1.0` in the upgrade (see the [Release Notes](../../RELEASE_NOTES.md)).

Step B - Publish (DRAFT → ACTIVE). Once the DPO has checked the draft against the signed RoPA baseline (lifecycle item 4), they click Publish.

- An organisation can have several live policies at once, such as one for customers, one for vendors and one for employees.
- But only one version of each policy can be `ACTIVE` at a time.
- Publishing a new version while an older one is live sends the new one for review (`UNDER_REVIEW`). The older version stays live meanwhile.
- When the new version's RoPA entries are approved, it goes live and the older one is archived. So a policy always has a live version.

### 2. Activate Apps and Set Up the Website Widget

Publishing a policy does not let an application use it. Before any integration goes live, the DPO does these steps in the console ([System Integration Guide](system-integration-guide.md#the-dpo-activates-your-app-first)):

1. Personas. Under Settings -> Personas, check the list. Each policy names its persona, and a persona has one live policy. A website notice is a policy of the persona `online_visitor`. A walk-in desk uses `offline_visitor`.
2. App details. The platform administrator sets each App's type (website, walk-in desk, mobile or other). For a website, they also add its web addresses.
3. Activate. Under Apps, the DPO activates each App. Until then, every call with its key is refused.
   - A website App has two separate switches: its hosted widget, and its own banner behind the web team's backend (which turns on its API key). Apps -> Manage opens a screen that offers both, each with its own steps and its own Deactivate. Use either or both, and change over whenever you choose.
   - A walk-in desk is activated by reviewing the `offline_visitor` policy.
   - A mobile or other App is activated by linking a policy and purposes.
   - Apps connected before v0.6.2 stay active, marked *not reviewed*, until the DPO reviews them.
4. Hand over. Give the web team the widget's embed code, or give the integrating team the App's API key.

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

Which purposes an erasure reaches. When a person asks for erasure, the CMS raises a purge request (`PURGE_INITIATED`, trigger `ErasureRequest`). It raises one for each App that checked, collected or is linked to:

- every purpose the person consented to, including ones withdrawn earlier;
- every purpose resting on `7(a)`: data the person gave of their own accord, such as the delivery address given to place an order. The right to erasure covers it (DPDP s.12(1)), though the person never made a choice for it.

Purposes on other s.7 clauses, or on a legal obligation, get no purge request. The ground that allows the processing does not end with the request. A purpose with no linked App is still recorded for the DPO, so it is not missed.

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

### Consents given before the Act

People who agreed before the Act must be sent a notice (s.5(2)). As DPO, open Principals and choose Load earlier consents. Pick the policy and a CSV file with `customer_id`, `purpose_id`, `consent_date`, `language` and, for children, `is_child`. Check the file, then load it. Keep the page open. Loading the same file again is safe. Load only consents given before the Act applied: the CMS does not check the date against it. Retention periods run from the day of loading.

### Access requests

For an access request, open it under Rights and choose Draft summary. It is built from the consent records and the RoPA, so keep the processors in your policy and RoPA complete. Check it, add what the CMS does not know, and mark the request Fulfilled. The person reads it in My Rights.

### Who viewed personal data

Viewing a person's records is logged. Filter the Audit screen by Personal Data Viewed. Entries appear within a few minutes.

---

## 6. Data Export & Extraction

Besides the JSON client API (see the [System Integration Guide](system-integration-guide.md)), the console offers bulk exports for compliance records and reports. All are CSV (`text/csv`), so they open in any spreadsheet. You are not tied to any vendor.

### RoPA Register Export

`POST /api/v1/console/ropa` with `_func: export_ropa` and a `fiduciary_id` downloads the organisation's full Record of Processing Activities as a CSV file (`ropa_export.csv`). Each entry has:

- activity name, purpose, legal basis, s.7 clause and basis justification;
- data categories and data subject categories;
- retention period and start event;
- processors, transfers abroad and security measures;
- status, version, and the counts of live and withdrawn consents.

The download is immediate; there is no job queue. An optional `legal_basis` limits it to one basis. `"legal_basis": "not_consent"` exports the legitimate-use register: every activity not based on consent.

### Background Export Jobs (Reports Console)

Larger exports run in the background through the `Job` service (`_func: create_job`, `list_jobs`, `download_file`), so they don't hold up the request:

1. `create_job` queues a job with `job_type: EXPORT`, a `subtype` naming the data, and an optional date range. The subtypes are `CONSENT`, `PRINCIPAL`, `COMPLIANCE`, `GRIEVANCE`, `AUDIT`, `PARENT_CONSENT`, `ADMIN_LOGS`, `ROPA_REPORT`, `MINOR_GUARDIAN_AUDIT` and `NOTIFICATION_LOG`. `NOTIFICATION_LOG` covers one day per export: `start_date` and `end_date` must be the same date.
2. A background worker (`JobManager`) picks up the `PENDING` job, runs the query, and writes a CSV file to disk (`TSI_EXPORT_PATH`, by default `/var/lib/tsi/exports/`).
3. `list_jobs` shows the job's status (`PENDING` -> `COMPLETED`), so the console can show progress.
4. `download_file` returns the finished file as `text/csv`. Only the caller's own organisation (or an `ADMIN`) can fetch it. A job ID from another organisation gets `403 Forbidden`. The file path is checked against the export folder, so it cannot point elsewhere.

### Auditing Minor Consent (Guardian Reference)

This section covers the DPO's view. For the full picture (what the application must do, what the CMS stores, and the limits), see the [Parental Consent Guide](parental-consent-guide.md).

The CMS does not decide who is a minor. It also does not stop consent being recorded without a guardian reference, because the guardian's check can take days. That is the collecting application's job. When it knows the person is a minor, it must:

1. record the guardian check with `record_parent_consent`. This is what marks the person as a minor;
2. send the `verification_log_id` it returns with `record_consent`. If the check arrives later, record the consent again with it.

The application can send `is_minor: true` with the consent. The CMS then refuses it for processing (`validate_consent` returns `GUARDIAN_VERIFICATION_PENDING`) until the guardian is verified. Until the reference is recorded, the consent shows as "Missing reference" below. Follow it up with the application's owner.

What the CMS gives you is a way to check afterwards. DPO Console -> Principals -> Guardian Consent Audit shows, for every principal flagged `MINOR` or with a lawful guardian, whether each consent record has a guardian reference that belongs to that child:

| Finding | Meaning |
|---|---|
| OK | A reference is there. The verification log is for this child and this organisation, and its guardian matches the principal's `guardian_id`. |
| Missing reference | A consent has no `verification_log_id`. A record that only withdraws, or carries earlier choices forward, needs none and is not listed. |
| Reference mismatch | The reference points to a log for another child, another organisation or another guardian. |

The panel lists the 100 most recent findings. It can be limited to active consents. For an auditor, Reports -> Guardian Consent Audit exports every consent record of these principals as CSV, findings first, for the consent dates you choose. Pick a wide range to get everything.

What it cannot tell you:

- It only covers principals an application has flagged as `MINOR`, or as having a lawful guardian. The default is `ADULT`.
- It checks no one's age or identity.
- Consents given before an application flagged the person show as "Missing reference". Review those with the integration's owner. Don't treat them as automatic breaches.

### What affected people are told

To report a breach the DPO fills in what happened, where, what it may mean for people, what is being done and what they can do. Preview Message shows what each person will get: the message template, then these points and the contact from the notice (r.7(1)). The text goes out as typed, in every language of the template, so write it in the languages people need. The headings are in English. Your systems deliver it, through the webhook or by polling.

### Breach Notification Deadline

Every breach reported since v0.5.4 has a deadline: the time it was detected plus 72 hours.

- The DPO can shorten the window in Settings -> Breach Notification Deadline, to between 1 and 72 hours. It cannot go past the legal 72.
- The deadline is fixed when the breach is reported. Changing the setting later only affects new breaches.
- The clock runs while the incident is `OPEN`. It stops the first time the DPO moves it to `CONTAINED` or `RESOLVED`.
- The DPO Dashboard lists open incidents with a countdown, and flags those past their deadline. The Breach page shows each incident's state: counting, overdue, met, or met late.
- It is only shown on the dashboard. No emails or push messages are sent, so the DPO must check the Dashboard.
- Breaches reported before the upgrade show as "not tracked". The CMS does not guess a deadline for them.

### Informing the Data Protection Board

Telling the affected people and telling the Board are two separate duties, with two clocks.

- For every breach reported in v0.6 or later, the Board deadline is also fixed when it is reported: detection time plus the same window, 72 hours by default.
- On the breach page, Board intimation records when the Board was told and the Board's reference. It can be recorded once. The time cannot be in the future or before detection.
- The DPO is alerted once when the deadline is less than 12 hours away, and once if it passes with nothing recorded.
- The DPO Dashboard shows both clocks for each breach. Breaches reported before v0.6 show as "not tracked".
- The PDF report can be downloaded at any time, because the Board's detailed report is due within 72 hours and the breach may still be open. An open breach is marked "interim report".
- Fill in the cause, findings on who caused it and how it will be prevented under Details for the Board Report, as the investigation goes. Anything empty prints as "Not yet recorded" (r.7(2)).

Details: [Erasure, retention and breach](../security/erasure-retention-breach.md).

### Bulk CSV Import (Breach Notification)

Data can also go the other way. The Breach module (the `_func` handlers in `Breach.java`) accepts a CSV upload of affected people's IDs. It is queued as a `BREACH_NOTIFY` background job, for lists too long for the text box.

---

## 7. Production Infrastructure

Once a policy is published, the system itself must be made safe before it holds real personal data: secrets, a non-root user, disk encryption, a closed network, and backups. That is work for system administrators. The [Production Deployment Guide](production-deployment-guide.md) covers it.

Principal IDs. Decide early which ID your application sends as the person's `user_id`.

- Use an opaque ID from your own system, such as a customer number or a UUID. Not an email address or phone number.
- Put the kind of principal in front: `c-1234` for a customer, `e-2345` for an employee. Then systems with overlapping numbers never share a record.
- A person who is both is two principals.

See [Choosing the principal ID](system-integration-guide.md#choosing-the-principal-id). The Rights Portal is a tool for trying the system. Real people use your own application.

---

## 8. Operational Responsibilities Summary

| Task | Who does what |
|---|---|
| Data Discovery | Send questionnaires to engineering leads, and combine the answers by hand. |
| RoPA Mapping | Keep a `.txt` blueprint, matched to the code by hand. |
| DPIA & Risk Ops | Fill in DPIA templates and send them to the DPO to sign. |
| Policy Upload | Format and check the JSON policy file. Create and publish it in the DPO Console. |
| Source Validation | Put `X-API-Key` and `X-API-Secret` in the headers of API calls (checking consent, erasure and so on). |
| Data Retention | Review the RoPA list from time to time. Run the erasure scripts. |
| Rights Requests | Handle access and correction requests in Rights: assign, act, record the outcome. Set `ACCESS_SLA_DAYS` and `CORRECTION_SLA_DAYS` only once counsel confirms the timelines. See [Access and correction requests](../security/rights-requests.md). |
| Purposes and Withdrawal | Close a purpose that is no longer needed (in ROPA: Close purpose, then Revise policy to publish a version without it). Write what happens when each purpose is withdrawn. See [Nominations and purpose lifecycle](../security/nominations-and-purpose-lifecycle.md). |
| Legal Holds | Place and release holds in Compliance when a court order or an investigation needs data kept. Every hold has a reason and an end date. |
| Access and Security | Enrol every ADMIN, DPO and AUDITOR in MFA. Role and tenant checks are always on, so test each role in staging first. See [Access control rollout](../security/access-control-rollout.md) and [Key management](../security/KEY_MANAGEMENT.md). |
