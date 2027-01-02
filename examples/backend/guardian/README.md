# Guardian consent for a person with a disability

`try-guardian-consent.sh` shows what your application calls when a person with a disability has a lawful guardian, and what the CMS answers. It runs against your own instance and checks each answer. Use a test installation: it creates test principals and consent records, which are kept.

See the [Parental and Guardian Consent Guide](../../../docs/guides/parental-consent-guide.md#persons-with-a-disability-who-have-a-lawful-guardian).

## Set up

1. Run a v0.7 instance. An existing database needs `db/40_guardianship.sql` and `db/41_guardian_actions.sql`.
2. In the console, upload `examples/policy/retail/apna_mart_customer_v1.json`, send it for review and publish its RoPA entries. That makes it live.
3. Create an App, link it to the purpose `purpose_account_loyalty`, activate it and create an API key with read and write access.

## Run

```bash
API_KEY=<key> API_SECRET=<secret> POLICY_ID=<policy id> PURPOSE_ID=purpose_account_loyalty \
./try-guardian-consent.sh
```

It needs `curl` and `jq`. Set `BASE_URL` if the CMS is not at `http://localhost:8080`.

## What it shows

| Step | Call | Answer |
|---|---|---|
| Guardian known, appointment not yet checked | `record_consent` with `has_lawful_guardian: true` | Recorded. `validate_consent` says `GUARDIAN_VERIFICATION_PENDING`. |
| Appointment checked | `record_guardian_consent` | Returns a `verification_log_id`. |
| Consent without that reference | `record_consent` | `403` |
| Guardian consents | `record_consent` with `verification_log_id` | Recorded, and may be acted on. |
| Guardian withdraws for the person | `withdraw_consent` with `verification_log_id` | Recorded with the guardian. An unknown reference gets `400`. |
| Guardianship ended by the DPO | `validate_consent` | `GUARDIANSHIP_ENDED`. The person is asked again. |

The order reference and names in the script are made up. The CMS does not check an appointment. Your application does.
