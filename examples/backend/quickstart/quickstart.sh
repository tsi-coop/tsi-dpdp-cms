#!/usr/bin/env bash
# The calls of the System Integration Guide quickstart, in order, for one made-up person: get the notice, record,
# check, withdraw, ask for erasure, then fetch and confirm that person's purge requests. Use a test installation:
# it creates consent and purge records, which are kept. It erases nothing in your systems.
#
# Before you start: the DPO has published the sample customer policy
# (examples/policy/website/website_customer_v1.json) and activated your App. Until then every call gets 403.
#
# Usage:
#   API_KEY=<uuid> API_SECRET=<secret> FIDUCIARY_ID=<uuid> POLICY_ID=<policy id> ./quickstart.sh [user_id]
#
# The key needs the READ, WRITE and PURGE scopes. BASE_URL defaults to http://localhost:8080.
# POLICY_VERSION defaults to 1.0. WAIT_SECONDS (default 300) is how long to wait for the purge requests.
# Requires: curl, jq.
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
: "${API_KEY:?Set API_KEY to an App API key}"
: "${API_SECRET:?Set API_SECRET to that key\'s secret}"
: "${FIDUCIARY_ID:?Set FIDUCIARY_ID to the fiduciary of the App}"
: "${POLICY_ID:?Set POLICY_ID to the active customer policy}"
POLICY_VERSION="${POLICY_VERSION:-1.0}"
WAIT_SECONDS="${WAIT_SECONDS:-300}"
WHO="${1:-c-quickstart-$(date +%s)}"
for c in curl jq; do command -v "$c" >/dev/null || { echo "ERROR: $c is needed." >&2; exit 1; }; done

BODY=""
cms() { # resource, JSON body; sets BODY, stops on an error
  local out status
  out="$(curl -sS -w $'\n%{http_code}' -X POST "$BASE_URL/api/v1/client/$1" -H 'Content-Type: application/json' \
    -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" -d "$2")"
  status="${out##*$'\n'}"
  BODY="${out%$'\n'*}"
  case "$status" in 2*) ;; *) echo "FAILED: HTTP $status $BODY" >&2; exit 1 ;; esac
}
check() {
  cms consent "$(jq -nc --arg u "$WHO" '{_func:"validate_consent", user_id:$u, required_purpose_id:"customer_analytics"}')"
  echo "  may we use analytics data? $(jq -r .consent_granted <<<"$BODY")"
}

echo "Person: $WHO"
echo "1. Get the notice"
cms policy "$(jq -nc --arg f "$FIDUCIARY_ID" --arg p "$POLICY_ID" '{_func:"get_active_policy", fiduciary_id:$f, policy_id:$p, jurisdiction:"IN"}')"
echo "  $(jq -r '.policy_content.en.title' <<<"$BODY")"

echo "2. Record their choices"
cms consent "$(jq -nc --arg u "$WHO" --arg p "$POLICY_ID" --arg v "$POLICY_VERSION" --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{_func:"record_consent", user_id:$u, policy_id:$p, policy_version:$v, data_point_consents:[
     {data_point_id:"customer_account", consent_granted:true, purpose_agreed_to:"Your Account", timestamp_updated:$t},
     {data_point_id:"customer_analytics", consent_granted:true, purpose_agreed_to:"Account Analytics", timestamp_updated:$t}]}')"

echo "3. Check before use"
check

echo "4. Withdraw analytics"
cms consent "$(jq -nc --arg u "$WHO" --arg p "$POLICY_ID" '{_func:"withdraw_consent", user_id:$u, policy_id:$p, purpose_ids:["customer_analytics"]}')"
check

echo "5. Ask for erasure"
cms consent "$(jq -nc --arg u "$WHO" --arg p "$POLICY_ID" '{_func:"erasure_request", user_id:$u, policy_id:$p}')"

echo "6. Fetch the purge requests"
echo "  The nightly run raises them. To see them now: DPO console, Compliance, Run Compliance Check, for $WHO."
ids=""
for ((waited = 0; waited <= WAIT_SECONDS; waited += 10)); do
  cms compliance '{"_func":"list_purge_requests","status":"PURGE_INITIATED"}'
  ids="$(jq -r --arg u "$WHO" '.[] | select(.user_id == $u) | .id' <<<"$BODY")"
  [ -n "$ids" ] && break
  sleep 10
done
[ -n "$ids" ] || { echo "  None yet. Run the check, then call list_purge_requests again."; exit 0; }

echo "7. Confirm (your application erases the data first)"
for id in $ids; do
  cms compliance "$(jq -nc --arg i "$id" '{_func:"update_purge_status", id:$i, status:"PURGE_COMPLETED", details:"Quickstart: test data, nothing to erase."}')"
  echo "  confirmed $id"
done
echo "Done."
