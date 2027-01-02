#!/usr/bin/env python3
"""Asks you about each purge request for your App, and reports the answer to the CMS.

It polls for PURGE_INITIATED requests, prints each one and asks whether the data has been
removed in your system. Your answer goes back with update_purge_status. A request you skip
stays PURGE_INITIATED and is asked again.

You also see requests that have no App linked. No one else would see them, so they are marked,
and you can acknowledge them.

The DPO must activate the App before its key works. Until then every call gets 403.

    API_KEY=<id> API_SECRET=<secret> python3 purge-handler.py

Optional: BASE_URL (http://localhost:8080), POLL_SECONDS (30).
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

fiduciary_names = {}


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
    try:
        for f in call("/api/v1/public/principal", {"_func": "list_active_fiduciaries"}, with_key=False):
            domain = f.get("primary_domain")
            fiduciary_names[f["fiduciary_id"]] = "%s (%s)" % (f["name"], domain) if domain else f["name"]
    except Exception as e:
        print("Could not load the fiduciary list: %s" % e)


def ask(prompt):
    return input(prompt).strip()


def update(request_id, status, details):
    try:
        call("/api/v1/client/compliance",
             {"_func": "update_purge_status", "id": request_id, "status": status, "details": details})
        print("  Updated %s -> %s" % (request_id, status))
    except Exception as e:
        print("  Failed to update %s: %s (it stays PURGE_INITIATED)" % (request_id, e))


def handle(pr):
    orphan = pr.get("app_id") is None
    fiduciary_id = pr.get("fiduciary_id")
    print("[%s] Purge requested: id=%s user=%s purpose=%s trigger=%s fiduciary=%s%s" % (
        pr.get("initiated_at"), pr.get("id"), pr.get("user_id"), pr.get("purpose_id"), pr.get("trigger_event"),
        fiduciary_names.get(fiduciary_id, fiduciary_id),
        "  [NO APP LINKED, may not be yours]" if orphan else ""))
    if orphan:
        answer = ask("  No App is linked to this purpose. [k] nothing to do / [y] had data, purged it"
                     " / [n] failed / [s] skip: ").lower()
    else:
        answer = ask("  Has this purge been done in your system? [y] yes / [n] failed / [s] skip: ").lower()

    if answer.startswith("k"):
        update(pr["id"], "PURGE_COMPLETED", "No app processor linked - acknowledged, no purge action required")
    elif answer.startswith("y"):
        update(pr["id"], "PURGE_COMPLETED", ask("  Note (Enter for default): ") or "Purge completed via purge handler")
    elif answer.startswith("n"):
        update(pr["id"], "PURGE_FAILED", ask("  Failure note (Enter for default): ") or "Purge failed, reported via purge handler")
    else:
        print("  Skipped. It will be asked again.")


def main():
    if not API_KEY or not API_SECRET:
        sys.exit("Set API_KEY and API_SECRET to an App's key and secret.")
    sys.stdout.reconfigure(line_buffering=True)
    load_fiduciary_names()
    print("Polling %s every %ss for purge requests. Ctrl+C to stop." % (BASE_URL, POLL_SECONDS))
    while True:
        try:
            found = call("/api/v1/client/compliance",
                         {"_func": "list_purge_requests", "status": "PURGE_INITIATED", "page": 1, "limit": 50})
            if not found:
                print("No pending purge requests.")
            for pr in found:
                handle(pr)
        except EOFError:
            sys.exit("No one to answer (input closed). Requests are left pending.")
        except Exception as e:
            print("Poll failed: %s" % e)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
