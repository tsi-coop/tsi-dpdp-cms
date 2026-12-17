# Parental and Guardian Consent Guide

Document version: 1.1
Applies to: TSI DPDP CMS v0.5.4 and later. The audit view came in v0.5.4. The block on tracking and targeted ads came in v0.6.2.
Audience: developers who build consent screens for services that children use, and the DPOs and auditors who review them.

---

## 1. Overview

Section 9 of the DPDP Act says a child's data needs the verifiable consent of a parent or lawful guardian. It also bars tracking, behavioural monitoring and targeted advertising aimed at children. The Act and its Rules set the age that makes someone a child, and what counts as verifiable. Check them for your service. This guide covers only what the CMS does.

The work is split between three parties:

| Who | Does |
|---|---|
| Your application | Decides who is a child. Collects and verifies the guardian's consent (OTP, KYC provider, digital ID). Tells the CMS. |
| The CMS | Records the guardian's verification and links it to the child's consent. Keeps the child flag. Refuses tracking and ad purposes for a child. Shows the DPO where a link is missing. |
| The DPO or auditor | Reviews the audit view and follows up gaps with the application owner. |

The CMS does not check anyone's age or identity. It does not refuse a consent that has no guardian reference. It records what your application sends, and makes the gaps visible.

### Is an OTP enough for "verifiable" consent?

Usually not on its own. An OTP shows that someone controls a phone number or email address. It does not show that the person is an adult, or that they are this child's parent. A child can type their own number or borrow a parent's phone. The Act and the Rules expect you to take care that the person giving consent is an identifiable adult. Check the current Rules and take legal advice. From strongest to weakest:

1. A government digital-ID token, such as a DigiLocker token. This is the best option, because it ties the consent to a known adult. The CMS does not talk to DigiLocker. Your application runs the check and records the result in the CMS. See [Recording a DigiLocker token instead of an OTP](#recording-a-digilocker-token-instead-of-an-otp).
2. A guardian you have already verified. For example, a parent whose identity you checked at enrolment, linked to the child's account.
3. An OTP together with 1 or 2. The OTP then only confirms that the person present is the one you verified.
4. An OTP alone. This is weak. Use it only where the risk is low, and be ready to defend it.

The CMS records the method you used (`verification_mechanism`, `provider`, `reference`), so the audit shows how each guardian was verified. It does not judge whether the method was good enough.

### Recording a DigiLocker token instead of an OTP

Your application runs the DigiLocker flow. Once the guardian is verified as an adult, record it with the same `record_parent_consent` call used for an OTP (see [section 2](#2-the-flow-in-your-application)). Only the verification fields change:

```json
{
  "_func": "record_parent_consent",
  "child_principal_id": "c-4d21e8b0",
  "guardian_principal_id": "c-5b92c0de",
  "verification_mechanism": "DIGILOCKER_TOKEN",
  "provider_name": "DIGILOCKER",
  "verification_ref_id": "<the token reference DigiLocker returned>",
  "proof_metadata": { "adult_verified": true, "verified_at": "2026-10-27T10:00:00Z" }
}
```

- `verification_mechanism`: any short text, up to 50 characters. Use the same value every time (here `DIGILOCKER_TOKEN`). The audit and the Guardian Verification Log export can then tell DigiLocker checks from OTP checks.
- `verification_ref_id`: the DigiLocker token reference, so the check can be traced later. Do not store access tokens, passwords or identity documents.
- `proof_metadata`: the result and when it happened. Nothing more. Keep Aadhaar numbers and document contents out.
- The rest of the flow does not change: `record_consent` with the `verification_log_id`.

### No tracking or targeted advertising for a child

Section 9(3) bars tracking, behavioural monitoring and targeted advertising aimed at children. A guardian's consent does not lift it.

The DPO marks such purposes in the policy with `"child_restricted": true`. They must rest on consent. For a child, the CMS then:

- refuses a "yes" for them in `record_consent`, with `403`, and logs `CHILD_RESTRICTED_REFUSED`;
- answers `validate_consent` with `reason: RESTRICTED_FOR_CHILD`, even for a "yes" given before the CMS knew the person was a child.

Leave these purposes off the child's consent screen, or send them as not granted. The exemptions in the Rules are not handled yet.

## 2. The flow in your application

A child needs up to three calls. The guardian's check can take days, so the order is flexible. You may record the child's consent first, with `is_minor: true` and no reference, and finish the guardian steps later.

Until `record_parent_consent` verifies the guardian, `validate_consent` returns `consent_granted: false` with `reason: GUARDIAN_VERIFICATION_PENDING`. So an application that checks before processing cannot use that consent yet. Once the guardian is verified, the same consent validates. Nothing else needs to be sent.

For a complete audit trail, record the consent again with the `verification_log_id`. Name any one purpose; the child's other choices stay. Until then, the audit shows the consent as "Missing reference".

The usual order:

1\. Record the guardian's verification (`record_parent_consent`, WRITE scope):

```json
{
  "_func": "record_parent_consent",
  "child_principal_id": "c-4d21e8b0",
  "guardian_principal_id": "c-5b92c0de",
  "verification_mechanism": "INTERNAL_OTP",
  "provider_name": "ACME_AUTH",
  "verification_ref_id": "otp_tx_8f3a21",
  "proof_metadata": { "guardian_name": "A Parent", "timestamp": "2026-10-27T10:00:00Z" }
}
```

`child_principal_id`, `guardian_principal_id`, `verification_mechanism`, `provider_name`, `verification_ref_id` and `proof_metadata` are all required. `proof_metadata` must be a JSON object. Without them the call returns `400`. On success it returns `201` with a `verification_log_id`. Put your provider's transaction reference in `verification_ref_id`. `proof_metadata` is stored as sent, in the verification row only. Keep it to references and hashes, not documents or ID numbers.

2\. Link the identity (`link_user`). Only needed if the child started as an anonymous visitor:

```json
{
  "_func": "link_user",
  "anonymous_user_id": "anon_12345",
  "authenticated_user_id": "c-4d21e8b0"
}
```

This moves the visitor's consent history to the signed-in ID. See the [System Integration Guide](system-integration-guide.md). It does not mark anyone as a child: `link_user` ignores `age_category`, `guardian_id` and `verification_status`. The CMS marks a child in two ways only:

- `record_parent_consent` (step 1), when the guardian is verified;
- `is_minor: true` on `record_consent`, while the guardian is still pending.

3\. Record the consent with the reference (`record_consent`), for the child's ID, each time:

```json
{
  "_func": "record_consent",
  "user_id": "c-4d21e8b0",
  "policy_id": "learner_policy",
  "verification_log_id": "<the id from step 1>",
  "data_point_consents": [ ... ]
}
```

A verification does not expire in the CMS. Later consents from the same child can use the same `verification_log_id`. Decide your own rule for checking again.

Withdrawal and erasure need no guardian reference.

Worked example: `web/tour/parent-consent.html`, the education demo, runs these calls. Its guardian OTP is a placeholder that accepts `123456` in the browser. It shows the flow. It is not verification. A purpose may carry `"requires_parental_consent": true`. The demo uses it to decide what to show. The CMS ignores it.

## Persons with a disability who have a lawful guardian

Section 9(1) also needs the verifiable consent of the lawful guardian of a person with a disability who has one. Rule 11 asks you to take care that the guardian was appointed by a court, a designated authority or a local level committee. Check the current Rules with counsel. Since v0.7 the CMS records this apart from age. Such a person is not a child, so the block on tracking and targeted ads does not apply.

Your application checks the appointment order. The CMS does not. It records what you send.

1. If you know there is a guardian but have not checked the appointment, send `has_lawful_guardian: true` with `record_consent`. The consent is recorded. `validate_consent` answers `GUARDIAN_VERIFICATION_PENDING`.
2. Once checked, call `record_guardian_consent`. It needs an API key. A principal's own token is refused.

```json
{
  "_func": "record_guardian_consent",
  "principal_id": "u-81c2",
  "guardian_principal_id": "u-44af",
  "verification_mechanism": "DOCUMENT_CHECK",
  "verification_ref_id": "<your reference for the check>",
  "appointing_authority": "LOCAL_LEVEL_COMMITTEE",
  "order_reference": "<number of the appointment order>",
  "order_date": "2026-01-15",
  "valid_until": "2029-01-14"
}
```

`appointing_authority` is `COURT`, `DESIGNATED_AUTHORITY` or `LOCAL_LEVEL_COMMITTEE`. `valid_until` is optional.

3. Send the returned `verification_log_id` with each `record_consent` the guardian gives. A "yes" without it is refused with `403`. A "no" is always taken. Ask the guardian again for anything the person agreed to before, since only the guardian's consent counts.
4. When an order is revoked or replaced, the DPO ends the guardianship on the Principals screen, with a reason. A passed `valid_until` ends it too.

After it ends, `validate_consent` answers `GUARDIANSHIP_ENDED` for consent the guardian gave. Ask the person again. Their own consent counts from then on. Confirm this with counsel where capacity is in doubt.

Do not send the type of disability or any medical detail, in any field. The CMS does not need it.

Use `validate_consent` before you process. `get_active_consent` returns the record as it was given, with `guardianship_status`.

The website widget cannot check a guardian. It refuses new consent for such a person and still takes withdrawals.

A script that runs these calls is in [examples/integration/guardian-consent](../../examples/integration/guardian-consent/).

## What a child or a ward can do with their own sign-in

A principal's own token, including the wallet's sync token, can switch a purpose off. It cannot switch one on or ask for erasure, for a child or a person with a lawful guardian. Grievances and rights requests stay open. Your application acts for the parent or guardian with its API key.

This rule does not cover calls with your API key. After a parent is verified, a later "yes" by API key counts even without the reference. The Guardian Consent Audit lists it as missing a reference. Make sure the person at your screen is the parent.

For a child, `get_active_consent` returns `guardian_verification_status` (`PENDING` or `VERIFIED`). Processors should use `validate_consent`, which already refuses a pending one.

## When a parent or guardian acts for the person

You can send the `verification_log_id` with `withdraw_consent`, `erasure_request`, `submit_grievance` and `submit_rights_request`. It is optional. It records which parent or guardian acted.

It must be a verification of that person, and for a lawful guardian the current one. Otherwise the call returns `400`. A principal's own token may not send it.

The DPO sees the guardian on the grievance and rights request screens. The Guardian Actions Audit export (Reports) lists these actions for children and persons with a lawful guardian, with or without a guardian named.

The CMS records what your application says. It cannot tell who was at your screen.

## When a child turns 18

The CMS holds no date of birth. Your application sends `mark_adult` with the `user_id`, using its API key. The restrictions on children then stop, and the person can use their own sign-in like any adult.

If the person asks the organisation before your application has sent it, the DPO can do it in the console:

1. Check their age.
2. Open Principals and find the person. Click Mark as adult.
3. Give a reason and the reference of their grievance or rights request. You can log a new one there.

Only the DPO can do this. The audit log keeps who did it, the reason and the reference. The screen cannot mark the person as a child again.

The parent's consent stays until it is changed. You can then get a new consent from the new adult, and record it without a `verification_log_id`.

The person leaves the Guardian Consent Audit. The records and the parent's verification are kept.

## 3. What the CMS stores

- One `parental_verification_logs` row per verification: child, guardian, method, provider, reference, proof, fiduciary and time. Export it from Reports -> Guardian Verification Log.
- On the principal (`data_principal`): `age_category`, `guardian_id` and `verification_status`.
- On each consent record: the `verification_log_id` you sent.
- An audit-trail entry for the verification. It holds the child, the guardian, the method and the `verification_log_id`, not `proof_metadata`. The audit trail cannot be changed, so the proof stays in the verification row, where it can be erased. Entries written before v0.7 still hold the proof. They are left as they are, because changing them would break the audit chain.

## 4. Auditing guardian references

DPO Console -> Principals -> Guardian Consent Audit covers every principal marked `MINOR`, and every person with a lawful guardian. The rest of this section speaks of a child. The same checks apply to both. For each consent record it shows whether there is a guardian reference that belongs to that child. Reports -> Guardian Consent Audit exports the same as CSV, problems first, for the dates you pick. Pick a wide range to see everything. The fiduciary's DPO, admins and operators can see the panel.

| Finding | Meaning | Usual cause |
|---|---|---|
| OK | There is a reference. Its log is for this child and this fiduciary, and its guardian matches the principal's `guardian_id`. | - |
| Missing reference | A consent (a "yes") has no `verification_log_id`. A record that only withdraws, or carries earlier choices forward, needs none and is not listed. | The guardian is still pending. Or the application did not send the reference. Or it marked the child after the consent was recorded. |
| Reference mismatch | The reference points to a log for another child, fiduciary or guardian. | The wrong log ID was sent, or the guardian on file changed. |

A finding is a question for the application owner. It is not an automatic breach. Recorded consents cannot be edited. To close a gap, record the consent again with the `verification_log_id` once the guardian is verified. Name any one purpose; the child's other choices stay. Or fix the integration and collect fresh consent with the reference.

## 5. Limits worth knowing

- Only principals marked `MINOR`, or with a lawful guardian, are covered. `ADULT` is the default. A child your application never marks does not show up in the audit, and looks like an adult to the CMS.
- Only your application can mark a child, through `record_parent_consent` or `is_minor: true`. The CMS never changes a stored `MINOR` to `ADULT` on its own. See [When a child turns 18](#when-a-child-turns-18).
- Consent before verification is accepted but held. It shows as "Missing reference" until it is recorded again with the reference. `validate_consent` refuses it until the guardian is verified.
- "Verified" means your application says so. The CMS checks that the reference exists and fits. It does not check that the guardian was really verified. Running the DigiLocker check is up to you (see [Is an OTP enough?](#is-an-otp-enough-for-verifiable-consent)).

## 6. Integrator checklist

- [ ] Decide how your service spots a child, and when you collect the guardian's consent.
- [ ] Call `record_parent_consent`. Call `link_user` if the child started anonymous. Then call `record_consent` with the `verification_log_id`.
- [ ] Send the `verification_log_id` with every consent for that child.
- [ ] Leave `child_restricted` purposes off the child's screen.
- [ ] Keep identity documents out of `proof_metadata`.
- [ ] After go-live, ask the DPO to check the Guardian Consent Audit and resolve any findings.

## 7. Related

- [System Integration Guide](system-integration-guide.md): all the consent calls.
- [Implementation Guide](implementation-guide.md): the audit view and exports for DPOs.
- [OpenAPI spec](../api/openapi.yaml): `record_parent_consent`, `link_user`, `record_consent`.
- [Regression test cases](../../tests/regression-test-cases.md): TC-RTS-12 (the flow) and TC-DPO-16a (the audit).
