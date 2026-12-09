#!/usr/bin/env bash
# A quick end-to-end check of the consent lifecycle together with re-consent, over HTTP against a running TEST instance:
# give consent, validate, a new notice version goes live with a changed purpose, validate and get_active_consent say it
# needs an answer, the principal answers again, withdraw, erase (a purge request is raised).
#
# Requires: curl, jq, and database access to the instance's database (to put the new policy version live).
#   BASE_URL=http://localhost:8080 API_KEY=<uuid> API_SECRET=<secret> POLICY_ID=<id of an ACTIVE policy at version 1.0> \
#   PSQL='docker exec -i <db container> psql -U postgres -d <db> -qAt' tests/lifecycle-reconsent-check.sh
#
# The App key needs the READ, WRITE and PURGE scopes. The policy must have the consent purposes purpose_alpha and purpose_beta, and no other App link. The script adds a
# version 2.0 (purpose_alpha's description changed), archives 1.0 and waits for the policy cache (30 s by default;
# POLICY_CACHE_WAIT overrides). It writes to the database: never run it against production.
set -uo pipefail
BASE_URL="${BASE_URL:-http://localhost:8080}"
API_KEY="${API_KEY:?API_KEY}"; API_SECRET="${API_SECRET:?API_SECRET}"; POLICY_ID="${POLICY_ID:?POLICY_ID}"; PSQL="${PSQL:?PSQL}"
WAIT="${POLICY_CACHE_WAIT:-32}"
USER_ID="e2e-$(date +%s)"
PASS=0; FAIL=0
post() { curl -sS -w '\n%{http_code}' -X POST "$BASE_URL/api/v1/client/$1" -H 'Content-Type: application/json' -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" -d "$2"; }
call() { local r; r=$(post "$1" "$2"); CODE=$(echo "$r" | tail -n1); BODY=$(echo "$r" | sed '$d'); }
check() { if [ "$2" = "$3" ]; then echo "[OK]   $1"; PASS=$((PASS+1)); else echo "[FAIL] $1: expected '$3', got '$2'"; echo "       $BODY" | cut -c1-300; FAIL=$((FAIL+1)); fi; }
choice() { echo "{\"data_point_id\":\"$1\",\"consent_granted\":$2,\"purpose_agreed_to\":\"$1\",\"timestamp_updated\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"; }
validate() { call consent "{\"_func\":\"validate_consent\",\"user_id\":\"$USER_ID\",\"fiduciary_id\":\"$FID\",\"required_purpose_id\":\"purpose_alpha\"}"; }
notified() { local n=0; for _ in 1 2 3 4 5; do n=$(post notification "{\"_func\":\"list_notifications\",\"recipient_type\":\"PRINCIPAL\",\"recipient_id\":\"$USER_ID\"}" | sed '$d' | jq --arg t "$1" '[.[]|select(.notification_type==$t)]|length' 2>/dev/null || echo 0); [ "${n:-0}" -gt 0 ] && break; sleep 1; done; check "$2" "$([ "${n:-0}" -gt 0 ] && echo yes || echo no)" yes; }

FID=$($PSQL -c "SELECT fiduciary_id FROM consent_policies WHERE id='$POLICY_ID' LIMIT 1")
echo "Principal $USER_ID, policy $POLICY_ID, fiduciary $FID"
# Start from version 1.0 live, so the script can be run again.
$PSQL >/dev/null <<SQL
DELETE FROM consent_policies WHERE id='$POLICY_ID' AND version='2.0';
UPDATE consent_policies SET status='ACTIVE' WHERE id='$POLICY_ID' AND version='1.0';
SQL
sleep "$WAIT"

echo "-- 1. Give consent under 1.0"
call consent "{\"_func\":\"validate_consent\",\"user_id\":\"$USER_ID\",\"fiduciary_id\":\"$FID\",\"required_purpose_id\":\"purpose_alpha\"}"
check "validate before any record: not granted" "$(echo "$BODY" | jq -r .consent_granted)" false
call consent "{\"_func\":\"record_consent\",\"user_id\":\"$USER_ID\",\"policy_id\":\"$POLICY_ID\",\"language_selected\":\"en\",\"data_point_consents\":[$(choice purpose_alpha true),$(choice purpose_beta false)]}"
check "record_consent returns 201" "$CODE" 201
notified CONSENT_GIVEN_NOTIFICATION "consent-given notification raised"
validate
check "validate: granted" "$(echo "$BODY" | jq -r .consent_granted)" true
check "validate: reconsent_needed false" "$(echo "$BODY" | jq -r .reconsent_needed)" false
check "validate: active version 1.0" "$(echo "$BODY" | jq -r .active_policy_version)" 1.0
call consent "{\"_func\":\"get_active_consent\",\"user_id\":\"$USER_ID\",\"fiduciary_id\":\"$FID\"}"
check "get_active_consent: nothing needs an answer" "$(echo "$BODY" | jq -c '.reconsent.needs_answer')" '[]'

echo "-- 2. Version 2.0 goes live with purpose_alpha changed"
$PSQL >/dev/null <<SQL
UPDATE consent_policies SET status='ARCHIVED', went_live_at=COALESCE(went_live_at, NOW() - interval '1 hour') WHERE id='$POLICY_ID' AND version='1.0';
INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at, went_live_at)
SELECT id, '2.0', fiduciary_id, NOW() - interval '1 minute', 'ACTIVE', jurisdiction,
       replace(policy_content::text, '"id": "purpose_alpha"', '"id": "purpose_alpha", "changed_in_2_0": "yes"')::jsonb, NOW(), NOW(), NOW()
FROM consent_policies WHERE id='$POLICY_ID' AND version='1.0';
SQL
echo "   waiting ${WAIT}s for the policy cache"; sleep "$WAIT"
validate
check "validate: still granted (only a signal)" "$(echo "$BODY" | jq -r .consent_granted)" true
check "validate: reconsent_needed true" "$(echo "$BODY" | jq -r .reconsent_needed)" true
check "validate: why CHANGED" "$(echo "$BODY" | jq -r .reconsent_why)" CHANGED
check "validate: active version 2.0" "$(echo "$BODY" | jq -r .active_policy_version)" 2.0
call consent "{\"_func\":\"get_active_consent\",\"user_id\":\"$USER_ID\",\"fiduciary_id\":\"$FID\"}"
check "get_active_consent lists purpose_alpha as CHANGED" "$(echo "$BODY" | jq -r '.reconsent.needs_answer[]|select(.purpose_id=="purpose_alpha")|.why')" CHANGED

echo "-- 3. The principal answers again"
call consent "{\"_func\":\"record_consent\",\"user_id\":\"$USER_ID\",\"policy_id\":\"$POLICY_ID\",\"language_selected\":\"en\",\"data_point_consents\":[$(choice purpose_alpha true)]}"
check "record_consent under 2.0 returns 201" "$CODE" 201
validate
check "validate: reconsent_needed false again" "$(echo "$BODY" | jq -r .reconsent_needed)" false
call consent "{\"_func\":\"get_active_consent\",\"user_id\":\"$USER_ID\",\"fiduciary_id\":\"$FID\"}"
check "get_active_consent: purpose_alpha no longer listed" "$(echo "$BODY" | jq -r '[.reconsent.needs_answer[]|select(.purpose_id=="purpose_alpha")]|length')" 0

echo "-- 4. Withdraw, then erase"
call consent "{\"_func\":\"withdraw_consent\",\"user_id\":\"$USER_ID\",\"policy_id\":\"$POLICY_ID\",\"reason\":\"lifecycle check\"}"
check "withdraw_consent returns 200" "$CODE" 200
notified WITHDRAWAL_ACKNOWLEDGMENT "withdrawal acknowledgement raised"
validate
check "validate after withdrawal: not granted" "$(echo "$BODY" | jq -r .consent_granted)" false
call consent "{\"_func\":\"erasure_request\",\"user_id\":\"$USER_ID\",\"policy_id\":\"$POLICY_ID\",\"reason\":\"lifecycle check\"}"
check "erasure_request returns 200" "$CODE" 200
notified ERASURE_REQUESTED_NOTIFICATION "erasure notification raised"

echo "-- 4b. The compliance run turns the erasure into purge requests"
# The erasure only flags the principal. Purge requests are created by the next compliance run (nightly, or run by the DPO),
# so queue one now; the scheduler picks it up within 2 minutes.
$PSQL >/dev/null <<SQL
INSERT INTO jobs (id, job_type, subtype, status, fiduciary_id, created_at) VALUES (uuid_generate_v4(), 'CES', 'FULL', 'PENDING', '$FID', NOW());
SQL
N=0; for _ in $(seq 1 48); do N=$($PSQL -c "SELECT COUNT(*) FROM purge_requests WHERE user_id='$USER_ID' AND fiduciary_id='$FID'"); [ "${N:-0}" -gt 0 ] && break; sleep 5; done
check "purge requests were raised for the principal" "$([ "${N:-0}" -gt 0 ] && echo yes || echo no)" yes
check "they were raised for the erasure, as initiated" "$($PSQL -c "SELECT COUNT(*) FROM purge_requests WHERE user_id='$USER_ID' AND fiduciary_id='$FID' AND trigger_event='ErasureRequest' AND status='PURGE_INITIATED'" | awk '{print ($1>0)?"yes":"no"}')" yes
notified PURGE_INIT_NOTIFICATION "purge-initiated notification raised for the principal"

echo "-- 5. Refusals"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/v1/client/consent" -H 'Content-Type: application/json' -H "X-API-Key: $API_KEY" -H "X-API-Secret: wrong" -d "{\"_func\":\"validate_consent\",\"user_id\":\"$USER_ID\",\"fiduciary_id\":\"$FID\",\"required_purpose_id\":\"purpose_alpha\"}")
check "a wrong secret is refused" "$CODE" 401

echo; echo "Summary: $PASS passed, $FAIL failed."
[ "$FAIL" -eq 0 ]
