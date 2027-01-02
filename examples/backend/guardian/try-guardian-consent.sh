#!/usr/bin/env bash
# Walks one person with a disability, who has a lawful guardian, through consent on a running instance,
# and checks each answer. It creates two new test principals. Use a test installation.
#
# Usage:
#   API_KEY=<uuid> API_SECRET=<secret> POLICY_ID=<policy_id> PURPOSE_ID=<purpose_id> \
#   ./try-guardian-consent.sh
#
# The DPO must activate the App before its key works. Until then every call gets 403.
#
# BASE_URL defaults to http://localhost:8080. POLICY_ID is an active policy and PURPOSE_ID a consent purpose
# of it, for example purpose_account_loyalty of examples/policy/retail/apna_mart_customer_v1.json.
#
# Ending a guardianship is done by console staff, so the script stops and asks you to do it. Run it in a
# terminal to include that part. Requires: curl, jq.

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
: "${API_KEY:?Set API_KEY to an App API key}"
: "${API_SECRET:?Set API_SECRET to that key\'s secret}"
: "${POLICY_ID:?Set POLICY_ID to an active policy}"
: "${PURPOSE_ID:?Set PURPOSE_ID to a consent purpose of that policy}"
command -v jq >/dev/null || { echo "ERROR: jq is needed." >&2; exit 1; }

RUN="$(date +%s)"
PERSON="test-ward-$RUN"
GUARDIAN="test-guardian-$RUN"
FAILED=0

call() { # JSON body; sets STATUS and BODY
  local out
  out="$(curl -sS -w $'\n%{http_code}' -X POST "$BASE_URL/api/v1/client/consent" \
    -H 'Content-Type: application/json' -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" -d "$1")"
  STATUS="${out##*$'\n'}"
  BODY="${out%$'\n'*}"
}

expect() { # description, expected status, jq test (optional)
  if [ "$STATUS" = "$2" ] && { [ -z "${3:-}" ] || jq -e "$3" >/dev/null 2>&1 <<<"$BODY"; }; then
    echo "  ok    $1"
  else
    echo "  FAIL  $1: HTTP $STATUS $BODY"
    FAILED=1
  fi
}

record() { # extra JSON fields
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  call "$(jq -nc --arg u "$PERSON" --arg p "$POLICY_ID" --arg d "$PURPOSE_ID" --arg t "$now" --argjson extra "$1" \
    '{_func:"record_consent", user_id:$u, policy_id:$p, data_point_consents:[{data_point_id:$d, consent_granted:true, purpose_agreed_to:$d, timestamp_updated:$t}]} + $extra')"
}

validate() {
  call "$(jq -nc --arg u "$PERSON" --arg d "$PURPOSE_ID" '{_func:"validate_consent", user_id:$u, required_purpose_id:$d}')"
}

echo "Person: $PERSON   Guardian: $GUARDIAN"

echo "1. Your application knows there is a guardian, but has not checked the appointment yet"
record '{"has_lawful_guardian": true}'
expect "the consent is recorded" 201
validate
expect "it may not be acted on" 200 '.consent_granted == false and .reason == "GUARDIAN_VERIFICATION_PENDING"'

echo "2. Your application checks the appointment order and records it"
call "$(jq -nc --arg u "$PERSON" --arg g "$GUARDIAN" '{_func:"record_guardian_consent", principal_id:$u, guardian_principal_id:$g,
  verification_mechanism:"DOCUMENT_CHECK", verification_ref_id:"example-check-1", appointing_authority:"LOCAL_LEVEL_COMMITTEE",
  order_reference:"EXAMPLE/LLC/2026/17", order_date:"2026-01-15"}')"
expect "the guardian is recorded" 201 '.verification_log_id'
LOG_ID="$(jq -r '.verification_log_id // empty' <<<"$BODY")"

echo "3. Only the guardian's consent counts"
record '{}'
expect "consent without the guardian's reference is refused" 403
record "$(jq -nc --arg l "$LOG_ID" '{verification_log_id:$l}')"
expect "consent with the guardian's reference is recorded" 201
validate
expect "it may be acted on" 200 '.consent_granted == true'

echo "   The guardian also acts for the person: withdrawal"
withdraw() { call "$(jq -nc --arg u "$PERSON" --arg l "$1" '{_func:"withdraw_consent", user_id:$u, verification_log_id:$l}')"; }
withdraw "00000000-0000-0000-0000-000000000000"
expect "an unknown reference is refused" 400
withdraw "$LOG_ID"
expect "the withdrawal is recorded as the guardian's" 200
record "$(jq -nc --arg l "$LOG_ID" '{verification_log_id:$l}')"
expect "the guardian consents again" 201

if [ ! -t 0 ]; then
  echo "4. Skipped: run in a terminal to try ending the guardianship."
else
  echo "4. The guardianship ends"
  echo "   In the console, sign in as the DPO, open Principals, find $PERSON under Recent Principals"
  read -r -p "   and choose 'End guardianship'. Then press Enter. "
  validate
  expect "the guardian's consent no longer counts" 200 '.consent_granted == false and .reason == "GUARDIANSHIP_ENDED"'
  record "$(jq -nc --arg l "$LOG_ID" '{verification_log_id:$l}')"
  expect "the former guardian can no longer consent" 403
  record '{}'
  expect "the person consents for themselves" 201
  validate
  expect "it may be acted on" 200 '.consent_granted == true'
fi

[ "$FAILED" = 0 ] && echo "All checks passed." || { echo "Some checks failed." >&2; exit 1; }
