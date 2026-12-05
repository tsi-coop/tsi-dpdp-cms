#!/bin/bash
# Checks what the public widget API refuses, against a running instance.
#
# It creates anonymous visitors, and with PSQL or ADMIN_TOKEN it briefly changes the App. Use a test App on a local or
# staging instance only, never production.
#
# Required
#   CMS_URL          e.g. http://localhost:8080
#   APP_ID           a website App whose widget is active, with a visitor purpose link
#   ORIGIN           one of that App's web addresses, e.g. https://www.example.com
#   PURPOSE          a consent purpose linked to the App
#   POLICY_VERSION   the linked policy's active version
# Optional: a check whose inputs are missing is reported as SKIP
#   INFO_PURPOSE                      a linked purpose that does not rest on consent
#   UNLINKED_PURPOSE                  a purpose the App is not linked to
#   OTHER_APP_ID, OTHER_ORIGIN        a second website App with an active widget
#   API_KEY, API_SECRET               a READ+WRITE key of an App of the same fiduciary that has no purpose link
#   OTHER_POLICY_ID, OTHER_PURPOSE    another active policy and a consent purpose of it (link_user across policies)
#   SIGNIN_API_KEY, SIGNIN_API_SECRET the READ+WRITE key of APP_ID itself, whose widget also serves signed-in users
#   ADMIN_TOKEN, CONSOLE_ORIGIN       a DPO console token, and the address the console is served from (deactivation)
#   PSQL                              command that runs SQL given on stdin, e.g. "docker exec -i db psql -qtA -U u -d d"
#                                     (inactive App, closed visitor, stored child)
#   JWT_SECRET                        the instance's token secret (expired token)
#   CHECK_LIMITS=1                    send requests until the limits refuse them; the address stays limited for a while
#
# Needs: bash, curl, openssl. The script stays within the per-address limit once; wait a minute before running it again.
set -uo pipefail

for v in CMS_URL APP_ID ORIGIN PURPOSE POLICY_VERSION; do
  [ -n "${!v:-}" ] || { echo "set $v (see the top of this file)"; exit 2; }
done
for c in curl openssl; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done

FAILS=0; PASSES=0; SKIPS=0
BODY=$(mktemp); HEAD=$(mktemp)
trap 'rm -f "$BODY" "$HEAD"' EXIT

pass() { echo "  PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS+1)); }
skip() { echo "  SKIP  $*"; SKIPS=$((SKIPS+1)); }
expect() { # expect <status regex> <actual> <description>
  if [[ $2 =~ ^($1)$ ]]; then pass "$3 ($2)"; else fail "$3: expected $1, got $2: $(head -c 300 "$BODY")"; fi
}

# widget <app> <origin or ""> <token or ""> <json> -> status; body in $BODY, headers in $HEAD
widget() {
  local h=(-H 'Content-Type: application/json')
  [ -n "$2" ] && h+=(-H "Origin: $2")
  [ -n "$3" ] && h+=(-H "X-Widget-Token: $3")
  printf '%s' "$4" | curl -s -o "$BODY" -D "$HEAD" -w '%{http_code}' -X POST "${h[@]}" --data-binary @- "$CMS_URL/api/v1/widget/$1"
}
rid() { openssl rand -hex 16; }
save() { # save <token> <purpose> <true|false> [action]
  widget "$APP_ID" "$ORIGIN" "$1" "{\"_func\":\"record_consent\",\"choices\":[{\"purpose_id\":\"$2\",\"granted\":$3}],\"policy_version\":\"$POLICY_VERSION\",\"action\":\"${4:-preferences}\",\"request_id\":\"$(rid)\"}"
}
token_in_body() { sed -n 's/.*"visitor_token":"\([^"]*\)".*/\1/p' "$BODY"; }
subject() { # the visitor ID inside a token
  local p; p=$(echo "$1" | cut -d. -f2 | tr '_-' '/+'); while [ $(( ${#p} % 4 )) -ne 0 ]; do p="$p="; done
  echo "$p" | base64 -d 2>/dev/null | sed -n 's/.*"sub":"\([^"]*\)".*/\1/p'
}
run_sql() { echo "$1" | $PSQL >/dev/null; }

echo "== what must work"
s=$(widget "$APP_ID" "$ORIGIN" "" '{"_func":"get_config"}'); expect 200 "$s" "get_config from a listed address"
grep -qi "^Access-Control-Allow-Origin: $ORIGIN" "$HEAD" && pass "the address is echoed for CORS" || fail "no CORS header for $ORIGIN"
grep -qi '^Access-Control-Allow-Credentials' "$HEAD" && fail "credentials are allowed" || pass "no credentials are allowed"
s=$(curl -s -o "$BODY" -D "$HEAD" -w '%{http_code}' -X OPTIONS -H "Origin: $ORIGIN" -H 'Access-Control-Request-Method: POST' "$CMS_URL/api/v1/widget/$APP_ID"); expect 204 "$s" "preflight from a listed address"
s=$(save "" "$PURPOSE" true accept_all); expect 200 "$s" "first save creates a visitor"
TOKEN=$(token_in_body)
[ -n "$TOKEN" ] || { fail "no visitor token returned; the rest cannot run"; exit 1; }
s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" '{"_func":"get_consent"}'); expect 200 "$s" "the visitor reads its choices"
grep -q "\"purpose_id\":\"$PURPOSE\",\"granted\":true\|\"granted\":true,\"purpose_id\":\"$PURPOSE\"" "$BODY" && pass "the choice is recorded" || fail "choice not found: $(cat "$BODY")"

echo "== address, function and request"
s=$(widget "$APP_ID" "https://not-this-site.invalid" "" '{"_func":"get_config"}'); expect 403 "$s" "wrong origin"
grep -qi '^Access-Control-Allow-Origin' "$HEAD" && fail "wrong origin was given a CORS header" || pass "wrong origin gets no CORS header"
s=$(widget "$APP_ID" "" "" '{"_func":"get_config"}'); expect 403 "$s" "no origin"
s=$(curl -s -o "$BODY" -w '%{http_code}' -X OPTIONS -H 'Origin: https://not-this-site.invalid' "$CMS_URL/api/v1/widget/$APP_ID"); expect 403 "$s" "preflight from a wrong origin"
s=$(widget "00000000-0000-0000-0000-000000000000" "$ORIGIN" "" '{"_func":"get_config"}'); expect 403 "$s" "unknown App"
for f in withdraw_consent erasure_request link_user get_policy list_consent_history; do
  s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" "{\"_func\":\"$f\"}"); expect 403 "$s" "function off the list: $f"
done
s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" '{"_func":"get_consent","user_id":"someone"}'); expect 400 "$s" "a user ID from the browser"
s=$(widget "$APP_ID" "$ORIGIN" "" "{\"_func\":\"get_config\",\"language\":\"$(head -c 40000 /dev/zero | tr '\0' x)\"}"); expect 413 "$s" "body over 32 KB"

echo "== tokens"
s=$(widget "$APP_ID" "$ORIGIN" "" '{"_func":"get_consent"}'); expect 401 "$s" "no token"
IFS=. read -r h p g <<<"$TOKEN"
c=${g:0:1}; [ "$c" = A ] && c=B || c=A
s=$(widget "$APP_ID" "$ORIGIN" "$h.$p.$c${g:1}" '{"_func":"get_consent"}'); expect 401 "$s" "tampered token"
if [ -n "${JWT_SECRET:-}" ]; then
  b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  eh=$(printf '{"alg":"HS256"}' | b64); now=$(date +%s)
  ep=$(printf '{"typ":"WIDGET_VISITOR","app":"%s","sub":"%s","jti":"%s","iat":%s,"exp":%s}' "$APP_ID" "$(subject "$TOKEN")" "$(rid)" $((now-7200)) $((now-3600)) | b64)
  es=$(printf '%s.%s' "$eh" "$ep" | openssl dgst -sha256 -hmac "$JWT_SECRET" -binary | b64)
  s=$(widget "$APP_ID" "$ORIGIN" "$eh.$ep.$es" '{"_func":"get_consent"}'); expect 401 "$s" "expired token"
  ep=$(printf '{"typ":"WIDGET_VISITOR","app":"%s","sub":"%s","jti":"%s","iat":%s,"exp":%s}' "$APP_ID" "$(subject "$TOKEN")" "$(rid)" "$now" $((now+600)) | b64)
  es=$(printf '%s.%s' "$eh" "$ep" | openssl dgst -sha256 -hmac "$JWT_SECRET" -binary | b64)
  s=$(widget "$APP_ID" "$ORIGIN" "$eh.$ep.$es" '{"_func":"get_consent"}'); expect 200 "$s" "control: the same token unexpired is taken, so expiry was the reason"
else skip "expired token (JWT_SECRET)"; fi
if [ -n "${OTHER_APP_ID:-}" ] && [ -n "${OTHER_ORIGIN:-}" ]; then
  s=$(widget "$OTHER_APP_ID" "$OTHER_ORIGIN" "" '{"_func":"get_config"}'); expect 200 "$s" "the other App answers its own address"
  s=$(widget "$OTHER_APP_ID" "$OTHER_ORIGIN" "$TOKEN" '{"_func":"get_consent"}'); expect 401 "$s" "token from another App"
  s=$(widget "$OTHER_APP_ID" "$ORIGIN" "" '{"_func":"get_config"}'); [ "$ORIGIN" = "$OTHER_ORIGIN" ] || expect 403 "$s" "one App's address on another App"
else skip "token from another App (OTHER_APP_ID, OTHER_ORIGIN)"; fi
s=$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" -H "Origin: ${CONSOLE_ORIGIN:-$CMS_URL}" --data '{"_func":"list_apps"}' "$CMS_URL/api/v1/admin/app"); expect '401|403' "$s" "widget token on an admin path"
s=$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" --data "{\"_func\":\"get_active_consent\",\"user_id\":\"$(subject "$TOKEN")\"}" "$CMS_URL/api/v1/client/consent"); expect '401|403' "$s" "widget token on a client path"
s=$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "X-Widget-Token: $TOKEN" --data "{\"_func\":\"get_active_consent\",\"user_id\":\"$(subject "$TOKEN")\"}" "$CMS_URL/api/v1/client/consent"); expect '401|403' "$s" "widget header on a client path"

echo "== signed-in users"
if [ -n "${SIGNIN_API_KEY:-}" ] && [ -n "${SIGNIN_API_SECRET:-}" ]; then
  backend() { curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "X-API-Key: $SIGNIN_API_KEY" -H "X-API-Secret: $SIGNIN_API_SECRET" --data "$1" "$CMS_URL/api/v1/client/consent"; }
  U="refusal-user-$(rid)"
  s=$(backend "{\"_func\":\"issue_widget_token\",\"user_id\":\"$U\"}"); expect 200 "$s" "the backend gets a user token"
  UT=$(sed -n 's/.*"widget_token":"\([^"]*\)".*/\1/p' "$BODY")
  s=$(widget "$APP_ID" "$ORIGIN" "$UT" '{"_func":"get_config"}'); expect 200 "$s" "the widget reads the signed-in notice with it"
  s=$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data "{\"_func\":\"issue_widget_token\",\"user_id\":\"$U\"}" "$CMS_URL/api/v1/client/consent"); expect '401|403' "$s" "a user token without the App's key"
  s=$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $UT" -H "Origin: ${CONSOLE_ORIGIN:-$CMS_URL}" --data '{"_func":"list_apps"}' "$CMS_URL/api/v1/admin/app"); expect '401|403' "$s" "user token on an admin path"
  for f in get_active_consent issue_widget_token; do
    s=$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $UT" --data "{\"_func\":\"$f\",\"user_id\":\"$U\"}" "$CMS_URL/api/v1/client/consent"); expect '401|403' "$s" "user token on a client path: $f"
  done
  s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" "{\"_func\":\"transfer_visitor\",\"visitor_token\":\"$TOKEN\"}"); expect 401 "$s" "a transfer without a user token"
  s=$(widget "$APP_ID" "$ORIGIN" "$UT" "{\"_func\":\"transfer_visitor\",\"visitor_token\":\"$UT\"}"); expect 409 "$s" "a user token given as the visitor's"
else skip "signed-in users (SIGNIN_API_KEY, SIGNIN_API_SECRET)"; fi

echo "== choices"
if [ -n "${INFO_PURPOSE:-}" ]; then
  s=$(save "$TOKEN" "$INFO_PURPOSE" true); expect 403 "$s" "a choice for a purpose that does not rest on consent"
else skip "non-consent purpose (INFO_PURPOSE)"; fi
s=$(save "$TOKEN" "${UNLINKED_PURPOSE:-no-such-purpose}" true); expect 403 "$s" "a purpose not linked to the App"
s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" "{\"_func\":\"record_consent\",\"choices\":[{\"purpose_id\":\"$PURPOSE\",\"granted\":false}],\"policy_version\":\"0.0-old\",\"action\":\"preferences\",\"request_id\":\"$(rid)\"}"); expect 200 "$s" "an off is taken even on an old notice"
s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" "{\"_func\":\"record_consent\",\"choices\":[{\"purpose_id\":\"$PURPOSE\",\"granted\":true}],\"policy_version\":\"0.0-old\",\"action\":\"preferences\",\"request_id\":\"$(rid)\"}"); expect 409 "$s" "a yes on an old notice"

echo "== link_user across policies"
if [ -n "${API_KEY:-}" ] && [ -n "${API_SECRET:-}" ] && [ -n "${OTHER_POLICY_ID:-}" ] && [ -n "${OTHER_PURPOSE:-}" ]; then
  s=$(save "$TOKEN" "$PURPOSE" true); expect 200 "$s" "the visitor says yes again"
  U="refusal-test-$(rid)"
  client() { curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "X-API-Key: $API_KEY" -H "X-API-Secret: $API_SECRET" --data "$1" "$CMS_URL/api/v1/client/consent"; }
  s=$(client "{\"_func\":\"record_consent\",\"user_id\":\"$U\",\"policy_id\":\"$OTHER_POLICY_ID\",\"data_point_consents\":[{\"data_point_id\":\"$OTHER_PURPOSE\",\"consent_granted\":true,\"purpose_agreed_to\":\"$OTHER_PURPOSE\",\"timestamp_updated\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}]}"); expect 201 "$s" "a user consents under the other policy"
  s=$(client "{\"_func\":\"link_user\",\"anonymous_user_id\":\"$(subject "$TOKEN")\",\"authenticated_user_id\":\"$U\"}"); expect 409 "$s" "link_user across policies"
else skip "link_user across policies (API_KEY, API_SECRET, OTHER_POLICY_ID, OTHER_PURPOSE)"; fi

echo "== state changes"
if [ -n "${PSQL:-}" ]; then
  V=$(subject "$TOKEN")
  s=$(save "$TOKEN" "$PURPOSE" false); expect 200 "$s" "the visitor says no"
  run_sql "UPDATE data_principal SET age_category = 'MINOR' WHERE user_id = '$V';"
  s=$(save "$TOKEN" "$PURPOSE" true); expect 403 "$s" "a grant by a stored child"
  run_sql "UPDATE data_principal SET age_category = 'ADULT', visitor_closed_at = NOW() WHERE user_id = '$V';"
  s=$(widget "$APP_ID" "$ORIGIN" "$TOKEN" '{"_func":"get_consent"}'); expect 401 "$s" "a closed visitor's token"
  run_sql "UPDATE apps SET status = 'INACTIVE' WHERE id = '$APP_ID';"
  s=$(widget "$APP_ID" "$ORIGIN" "" '{"_func":"get_config"}'); expect 403 "$s" "deactivated App"
  run_sql "UPDATE apps SET status = 'ACTIVE' WHERE id = '$APP_ID';"
else skip "stored child, closed visitor, deactivated App (PSQL)"; fi
if [ -n "${ADMIN_TOKEN:-}" ]; then
  admin() { curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $ADMIN_TOKEN" -H "Origin: ${CONSOLE_ORIGIN:-$CMS_URL}" --data "$1" "$CMS_URL/api/v1/admin/widget"; }
  s=$(admin "{\"_func\":\"deactivate_widget\",\"app_id\":\"$APP_ID\"}"); expect 200 "$s" "the DPO deactivates the widget"
  s=$(widget "$APP_ID" "$ORIGIN" "" '{"_func":"get_config"}'); expect 403 "$s" "deactivated widget"
  s=$(admin "{\"_func\":\"activate_widget\",\"app_id\":\"$APP_ID\",\"not_directed_at_children\":true}"); expect 200 "$s" "and activates it again"
else skip "deactivated widget (ADMIN_TOKEN)"; fi

if [ "${CHECK_LIMITS:-0}" = 1 ]; then
  echo "== limits"
  s=200; for _ in $(seq 1 40); do s=$(save "" "$PURPOSE" true); [ "$s" = 429 ] && break; done; expect 429 "$s" "too many new visitors from one address"
  s=200; for _ in $(seq 1 100); do s=$(widget "$APP_ID" "$ORIGIN" "" '{"_func":"get_config"}'); [ "$s" = 429 ] && break; done; expect 429 "$s" "too many requests from one address"
else skip "request limits (CHECK_LIMITS=1)"; fi

echo
echo "$PASSES passed, $FAILS failed, $SKIPS skipped"
[ "$FAILS" -eq 0 ]
