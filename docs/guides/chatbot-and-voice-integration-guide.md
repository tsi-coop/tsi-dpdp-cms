# Chatbot and Voice Helpline Integration Guide

Document version: 1.1
Audience: developers who connect chatbots, phone lines (IVR) or helpline CRMs to TSI DPDP CMS through its REST API.

---

## 1. Overview

This guide shows how to connect a chatbot or a phone helpline to TSI DPDP CMS, and the rules to follow.

In both cases the CMS holds the record of consent. Your system does not keep its own copy. It asks the CMS before it uses data, and it records every answer there, yes or no.

This guide does not cover each API call, logins or scopes. For those, see the [System Integration Guide](system-integration-guide.md) and the [OpenAPI spec](../api/openapi.yaml). For purge and notification events, see the [Webhook Integration Guide](webhook-integration-guide.md) and the [Client Polling Integration Guide](polling-integration-guide.md).

## 2. Chatbot Integration

The chatbot's backend calls the CMS as an App. It uses the App's `X-API-Key` and `X-API-Secret`. Keep these on the backend, never in the chat window. The DPO must activate the App in the console first; until then every call gets `403`. The chatbot stores no consent itself. It asks the CMS before it uses data or runs a tool.

![Chatbot Integration Architecture](../images/chatbot-integration-architecture.png)

### 2.1 Conversational Lifecycle

1. Start of the chat. The backend calls `get_active_policy` on `/policy`, with the `fiduciary_id`. The chatbot shows the notice in the user's language, or a short summary with a link to the full notice.
2. Ask for consent. The chatbot asks about each purpose, for example "Can we save your contact details?". Use Yes and No buttons, not free text, so each answer is clear.
3. Record the answer. The backend calls `record_consent` on `/consent` with `user_id`, `policy_id`, `language_selected`, `consent_mechanism` (for example `chatbot`) and `data_point_consents[]`. Record a "no" as well as a "yes". You need not ask about every purpose in one chat. Send only the purposes you asked about; the person's other choices stay. See "One purpose, or some purposes" in the [System Integration Guide](system-integration-guide.md#record-consent). A purpose you never asked about is not consent.
4. Check before acting. Before the backend stores data or takes an action, it calls `validate_consent` with the `user_id` and the `required_purpose_id` for that action.
5. Withdrawal. When the user says something like "Delete my data", the backend calls `withdraw_consent` or `erasure_request`.
6. Clean up. Your vector stores and message logs take the CMS purge webhooks, or poll the purge list. They remove the person's data and then confirm it to the CMS.

### 2.2 Implementation Rules and LLM Guardrails

- No guessing. Do not let an LLM reword the notice or decide that someone agreed. Handle consent in plain backend code, with real buttons. What you record must match the published policy version.
- Check every tool. Wrap each backend tool, such as `save_contact` or `create_ticket`, so it calls `validate_consent` first. If the answer is no, skip that step and carry on with the chat.
- Name the LLM as a purpose. Sending data to an outside LLM provider is a purpose of its own. List it in your RoPA and your notice.
- One ID everywhere. Use the same `user_id` in the chatbot and every other channel (see section 3.2). If you don't, a withdrawal in one channel cannot find the consent given in another.

## 3. Voice Telephony and Helpline Integration

On a phone helpline, the phone switch (the IVR) and the agents' CRM both call the CMS. They must use the same IDs.

![Voice Helpline Integration Architecture](../images/voice-helpline-integration-architecture.png)

### 3.1 Voice Call Lifecycle

1. Greeting. The IVR fetches the active notice from `/policy`. It plays a short notice, about 15 seconds, in the caller's language. It can also send an SMS or WhatsApp message with a link to the full policy.
2. Capture the answer. The caller presses a key ("Press 1 to agree") or says a short yes. The IVR turns this into a `record_consent` call on `/consent`. Set a `consent_mechanism` that names the channel, for example `ivr_dtmf`. If the call asks about one purpose, send just that purpose; the caller's other choices stay.
3. Check before the agent sees records. Before the call reaches an agent, the CRM calls `validate_consent` with the caller's `user_id` (the phone hash) and the purpose for the service, for example `HELPLINE_COUNSELING`. Only a "granted" answer opens the caller's records on the agent's screen.
4. Withdrawal by phone. A caller can withdraw through an IVR menu or by telling the agent. The agent's screen calls `withdraw_consent`. The CMS then raises purge requests, and its webhooks tell your CRM and MIS to delete the data.

### 3.2 Implementation Rules and Voice Guardrails

- One ID for the caller. Use a hash of the caller's phone number as the `user_id` in the IVR, the CMS and the CRM. Use a keyed hash, such as HMAC-SHA256 with a secret your backend holds. A plain hash is easy to reverse, because phone numbers are easy to guess.
- Agents see records only with consent. Agents must not see a caller's history unless there is valid consent for that counselling purpose. Your CRM enforces this by calling `validate_consent` before it shows the records.
- Keep proof of voice consent. Store the audio in your own storage, with a hash and a timestamp. Keep the hash and a reference next to the consent record, so the audio can be matched to the CMS audit trail.

> Note: `record_consent` does not take or store audio. The audio and its hash stay in your storage. The CMS keeps the consent record and the audit trail. The Legal module can turn the audit trail into evidence for court. The audio is not part of that, unless your system records the audio hash in a field you control.

## 4. Choosing Between Webhooks and Polling

You can receive purge and notification events by webhook or by polling. Webhooks are fast. They are retried, but delivery is still not guaranteed. Polling does not miss anything. For both channels above, use webhooks for quick clean-up, and run a regular poll to catch anything a webhook missed. See the [Webhook Integration Guide](webhook-integration-guide.md) and the [Client Polling Integration Guide](polling-integration-guide.md).
