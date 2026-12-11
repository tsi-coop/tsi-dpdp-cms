# Sunrise Books demo kit

Sunrise Books is a made-up online bookshop. The tour at /tour and the "in action" video both use it. With this kit you can follow the video step by step on your own install, and see the same screens.

Everything here is sample data. Use a test install, not production.

## Files

| File | Used in |
|---|---|
| `../../policy/website/website_customer_v1.json` | Card 5. The notice for signed-in customers. Policy ID `sunrise_customer`. |
| `../../policy/website/website_visitor_v1.json` | Card 10. The notice for website visitors, in English and Hindi. Policy ID `sunrise_website_visitor`. |
| `website_customer_v1_1.json` | Card 11. Version 1.1 of the customer notice. Only the Account Analytics text changes. |
| `seed_customers.py` | After card 7. Adds seven more customers, a grievance and a correction request. |
| `affected-principals.csv` | Card 16. The customers affected by the breach. |
| `../../integration/website-widget/` | Card 10. The sample website. |

## The organisation

| Field | Value |
|---|---|
| Name | Sunrise Books |
| Domain | sunrise-books.test |
| CMS hostname | consent.sunrise-books.test |
| Contact email | privacy@sunrise-books.test |
| Phone | +91 80 4000 1234 |

## People

Choose your own passwords. The CMS asks for at least 12 characters, with upper and lower case letters, a digit and a symbol.

| Name | Email | Role | Added by |
|---|---|---|---|
| Asha Admin | admin@sunrise-books.test | Admin | The setup page (card 1) |
| Divya Rao | dpo@sunrise-books.test | DPO | Admin, in CMS Users (card 4) |
| Omar Khan | ops@sunrise-books.test | Operator | DPO, in Team (card 4) |
| Anita Iyer | audit@sunrise-books.test | Auditor | Admin, in CMS Users (card 4) |

Customers sign in to the rights portal at /rights with their customer ID and the demo code 1234.

| Customer ID | Role in the story |
|---|---|
| cust-meera-01 | Gives and withdraws consent (cards 8 and 9), asks for her data and names a nominee (card 13), raises a grievance (card 14) |
| cust-joseph-08 | Asks for erasure, and has a legal hold (card 15) |
| riya.student@sunrise-books.test | A 14-year-old. Her guardian Kavita Menon gives consent (card 12). |
| cust-arjun-02 to cust-neha-07 | Added by `seed_customers.py`, so the lists are not empty |

## Values card by card

Card 7, Apps. The Admin registers the store's backend.

- App name: Sunrise Books Store. Type: Other (backend, integration).
- Contact: it@sunrise-books.test, +91 80 4000 2222.
- Purpose: Online store for signed-in customers. DPA reference: DPA-SB-2026-01.
- API key description: Store backend. Scopes: READ, WRITE and PURGE.
- The DPO then links the App to `sunrise_customer` and activates it.

After card 7, add the other customers:

```bash
CMS_URL=http://localhost:8080 API_KEY=<key id> API_SECRET=<secret> FIDUCIARY_ID=<id> python3 seed_customers.py
```

Card 9, consent verifier (/tour/consent-verifier.html). Customer cust-meera-01. Check customer_recommendations after she turns it off, then customer_account.

Card 10, website widget. The Admin registers a second App.

- App name: Sunrise Books website. Type: Website. Web address: http://localhost:3555.
- Contact: web@sunrise-books.test, +91 80 4000 3333.
- Purpose: Public website: cookie and consent banner. DPA reference: DPA-SB-2026-02.
- The DPO uploads `website_visitor_v1.json` as `sunrise_website_visitor` and sets up the widget.
- Cookies to clear: demo_analytics for Website Analytics, demo_marketing for Advertising & Marketing Measurement.
- Serve the sample website as its README says.

Card 11, a new version. Upload `website_customer_v1_1.json` as `sunrise_customer` version 1.1. Ask everyone again, with the reason "We now use a new analytics provider."

Card 12, parental consent (/tour/parent-consent.html). Use the Store App's key and secret, and policy `sunrise_customer`.

- Child: Riya (age 14), riya.student@sunrise-books.test.
- Guardian: Kavita Menon, +91 98450 11223. Demo code 123456.
- Purposes marked Not for children stay off.

Card 13, rights. Meera asks: "Please tell me what personal data you hold about me and who you share it with." Nominee: Suresh Iyer, suresh.iyer@example.test, Brother. The DPO assigns it to Omar Khan and records the outcome.

Card 14, grievance. Meera writes: subject "Still getting offers after I said no", "I turned off marketing last week but I still get offer emails."

Card 15, erasure. Joseph asks for erasure in the portal, under Consent History. The DPO runs the compliance check. Legal hold:

- Principal: cust-joseph-08. Purpose: customer_account.
- Reason: Open payment dispute: order records must be kept until it is settled.
- Reference: DISPUTE-2026-114. Until: 30 days ahead.

Card 16, breach.

- Title: Order export sent to the wrong vendor.
- Description: A daily order export with names and phone numbers was emailed to the wrong courier partner.
- Affected principals: upload `affected-principals.csv`.
- Steps for the people affected: Change the password of your Sunrise Books account and be careful of calls asking for order details.
- Board intimation reference: DPB/INT/2026/0412.

Card 17, evidence. Audit search and certificate for cust-meera-01. Case reference: DPB-2026-031.
