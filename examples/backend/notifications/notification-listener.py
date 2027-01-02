#!/usr/bin/env python3
"""Polls the TSI DPDP CMS notification API and prints each new notification.

Webhooks also send these (docs/guides/webhook-integration-guide.md). A delivery can still fail
after its retries, so polling is the reliable path.

The App's key identifies the fiduciary. You get every notification under it: to people, the DPO
and Apps. Each one is marked read once handled, so a restart does not show it again.

The DPO must activate the App before its key works. Until then every call gets 403.

    API_KEY=<id> API_SECRET=<secret> python3 notification-listener.py

Optional: BASE_URL (http://localhost:8080), POLL_SECONDS (30), PREFERRED_LANGUAGE (en).
Needs Python 3.8 or later. Nothing to install.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080").rstrip("/")
API_KEY = os.environ.get("API_KEY")
API_SECRET = os.environ.get("API_SECRET")
POLL_SECONDS = int(os.environ.get("POLL_SECONDS", "30"))
PREFERRED_LANGUAGE = os.environ.get("PREFERRED_LANGUAGE", "en")

TYPE_LABELS = {
    "CONSENT_GIVEN_NOTIFICATION": "Consent Given",
    "WITHDRAWAL_ACKNOWLEDGMENT": "Consent Withdrawn",
    "ERASURE_REQUESTED_NOTIFICATION": "Erasure Requested",
    "PURGE_INIT_NOTIFICATION": "Purge Initiated",
    "PURGE_CONFIRM_NOTIFICATION": "Purge Confirmed",
    "PURGE_ONHOLD_NOTIFICATION": "Purge On Legal Hold",
    "EXPIRY_NOTIFICATION": "Retention/Consent Expiry Reminder",
}
RECIPIENT_LABELS = {"PRINCIPAL": "Data Principal ID", "DPO": "DPO ID", "APP": "App ID"}

fiduciary_names = {}
policy_languages = {}


def call(path, body, with_key=True):
    headers = {"Content-Type": "application/json"}
    if with_key:
        headers["X-API-Key"] = API_KEY
        headers["X-API-Secret"] = API_SECRET
    request = urllib.request.Request(BASE_URL + path, json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        raise RuntimeError("HTTP %s %s" % (e.code, e.read().decode(errors="replace"))) from None


def load_fiduciary_names():
    """So that a line shows the organisation's name and not only its id."""
    try:
        for f in call("/api/v1/public/principal", {"_func": "list_active_fiduciaries"}, with_key=False):
            domain = f.get("primary_domain")
            fiduciary_names[f["fiduciary_id"]] = "%s (%s)" % (f["name"], domain) if domain else f["name"]
    except Exception as e:
        print("Could not load the fiduciary list: %s" % e)


def languages_of(fiduciary_id):
    """The languages of the live policy. A message can come in more languages than you offer."""
    if fiduciary_id not in policy_languages:
        found = []
        try:
            policy = call("/api/v1/client/policy",
                          {"_func": "get_active_policy", "fiduciary_id": fiduciary_id, "jurisdiction": "IN"})
            found = list(policy.get("policy_content") or {})
        except Exception as e:
            print("Could not read the policy languages: %s. Using en." % e)
        policy_languages[fiduciary_id] = found or ["en"]
    return policy_languages[fiduciary_id]


def dispatch(n):
    """Replace this with your email, SMS or push. recipient_id is an id, not an address."""
    kind = n.get("notification_type")
    fiduciary_id = n.get("fiduciary_id")
    lines = ["  [NOTIFY] To: %s: %s  Type: %s  Fiduciary: %s" % (
        RECIPIENT_LABELS.get(n.get("recipient_type"), n.get("recipient_type")), n.get("recipient_id"),
        TYPE_LABELS.get(kind, kind), fiduciary_names.get(fiduciary_id, fiduciary_id))]
    messages = n.get("messages") or {}
    if messages:
        offered = languages_of(fiduciary_id)
        for language in sorted(messages, key=lambda x: x != PREFERRED_LANGUAGE):
            if language in offered:
                lines.append("           Message [%s]: %s" % (language, messages[language]))
    print("\n".join(lines))


def poll(seen):
    found = call("/api/v1/client/notification",
                 {"_func": "list_notifications", "page": 1, "limit": 50, "unread_only": True})
    for n in found:
        if n["id"] in seen:
            continue
        seen.add(n["id"])
        fiduciary_id = n.get("fiduciary_id")
        print("[%s] %s  recipient=%s/%s fiduciary=%s id=%s" % (
            n.get("created_at"), TYPE_LABELS.get(n.get("notification_type"), n.get("notification_type")),
            n.get("recipient_type"), n.get("recipient_id"),
            fiduciary_names.get(fiduciary_id, fiduciary_id), n["id"]))
        dispatch(n)
        try:
            call("/api/v1/client/notification", {"_func": "mark_notification_read", "id": n["id"]})
        except Exception as e:
            print("Could not mark %s as read: %s" % (n["id"], e))


def main():
    if not API_KEY or not API_SECRET:
        sys.exit("Set API_KEY and API_SECRET to an App's key and secret.")
    sys.stdout.reconfigure(line_buffering=True)
    load_fiduciary_names()
    print("Polling %s every %ss. Ctrl+C to stop." % (BASE_URL, POLL_SECONDS))
    seen = set()
    while True:
        try:
            poll(seen)
        except Exception as e:
            print("Poll failed: %s" % e)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
