#!/usr/bin/env python3
"""
Adds the made-up Sunrise Books customers seen in the "in action" video, so the DPO screens are not empty.

It records consents for seven customers (cust-arjun-02 to cust-joseph-08), raises one grievance and one
correction request. Run it once, after card 7, when the Sunrise Books Store App is active.

Env:
    CMS_URL       default http://localhost:8080
    API_KEY       the App key's ID (X-API-Key)
    API_SECRET    the whole secret shown when the key was made (X-API-Secret)
    FIDUCIARY_ID  the Sunrise Books fiduciary ID (Admin -> Data Fiduciaries)

Standard library only:  python3 seed_customers.py
"""
import json, os, sys, urllib.error, urllib.request
from datetime import datetime, timezone

CMS = os.environ.get("CMS_URL", "http://localhost:8080").rstrip("/")
KEY, SECRET, FID = os.environ.get("API_KEY"), os.environ.get("API_SECRET"), os.environ.get("FIDUCIARY_ID")
POLICY = "sunrise_customer"


def call(service, body):
    req = urllib.request.Request(f"{CMS}/api/v1/client/{service}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-API-Key": KEY, "X-API-Secret": SECRET})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status
    except urllib.error.HTTPError as e:
        print(f"  {body['_func']}: HTTP {e.code} {e.read().decode()[:200]}")
        return e.code


def choice(purpose, yes):
    return {"data_point_id": purpose, "consent_granted": yes, "purpose_agreed_to": purpose,
            "timestamp_updated": datetime.now(timezone.utc).isoformat()}


def main():
    if not (KEY and SECRET and FID):
        sys.exit("Set API_KEY, API_SECRET and FIDUCIARY_ID first (see the top of this file).")
    people = ["cust-arjun-02", "cust-fatima-03", "cust-rahul-04", "cust-lakshmi-05", "cust-vikram-06", "cust-neha-07", "cust-joseph-08"]
    for i, user in enumerate(people):
        status = call("consent", {"_func": "record_consent", "user_id": user, "policy_id": POLICY, "language_selected": "en",
                                  "data_point_consents": [choice("customer_account", True), choice("customer_analytics", i % 2 == 0),
                                                          choice("customer_marketing", i % 3 == 0), choice("customer_recommendations", i % 4 != 3)]})
        print(user, status)
    print("grievance", call("grievance", {"_func": "submit_grievance", "user_id": "cust-rahul-04", "fiduciary_id": FID,
                                          "type": "CORRECTION_COMPLAINT", "subject": "Wrong delivery address",
                                          "description": "My address was corrected in the app but orders still show the old one."}))
    print("correction", call("rights", {"_func": "submit_rights_request", "user_id": "cust-neha-07", "fiduciary_id": FID,
                                        "type": "CORRECTION", "description": "My phone number has changed."}))


if __name__ == "__main__":
    main()
