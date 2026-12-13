#!/usr/bin/env bash
# End-to-end test of scripts/rotate-db-key.sh on throwaway containers. Needs a built WAR (mvn clean package).
set -uo pipefail
cd "$(dirname "$0")/.."
N="tsi-rotate-$$"; PORT="${PORT:-58094}"; FAILED=0
OLD=old-key-0123456789abcdef0123456789abcdef; NEW=new-key-fedcba9876543210fedcba9876543210
WORK="$(mktemp -d)"
cleanup() { docker rm -f "$N-app" "$N-db" >/dev/null 2>&1; docker network rm "$N" >/dev/null 2>&1; docker rmi "$N:test" >/dev/null 2>&1; rm -rf "$WORK"; }
trap cleanup EXIT
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $what"; else echo "FAIL  $what"; FAILED=1; fi; }
q() { docker exec -i "$N-db" psql -qAt -v ON_ERROR_STOP=1 -U tsi_admin -d tsi_cms "$@"; }
app() { # $1 = DB_ENCRYPTION_KEY
  docker rm -f "$N-app" >/dev/null 2>&1
  docker run -d --name "$N-app" --network "$N" -p "127.0.0.1:$PORT:8080" -e POSTGRES_HOST="jdbc:postgresql://$N-db:5432" -e POSTGRES_DB=tsi_cms \
    -e POSTGRES_USER=tsi_admin -e POSTGRES_PASSWD=sanity -e TSI_DPDP_CMS_ENV=local -e TSI_LOOKUP_SALT=sanity-salt -e DB_ENCRYPTION_KEY="$1" \
    -e JWT_SECRET=smoke-only-secret-0123456789abcdef0123456789abcdef -e TSI_BOOTSTRAP_TOKEN=boot "$N:test" >/dev/null
  timeout 90 bash -c "until curl -fsS -o /dev/null http://localhost:$PORT/healthz 2>/dev/null; do sleep 2; done"
}
login() { curl -s -o /dev/null -w '%{http_code}' -X POST "http://localhost:$PORT/api/v1/admin/operator" -H 'Content-Type: application/json' \
  -d '{"_func":"login","identifier":"admin@rotate.test","password":"Rotate-Test-Passw0rd!"}'; }
rotate() { printf 'ROTATE\n' | DB_CONTAINER="$N-db" APP_CONTAINER="$N-app" LOCAL_BACKUP_DIR="$WORK" NEW_DB_ENCRYPTION_KEY="$1" OLD_DB_ENCRYPTION_KEY="${2:-}" ./scripts/rotate-db-key.sh; }

docker build -q -t "$N:test" . >/dev/null || { echo "build the WAR first"; exit 1; }
docker network create "$N" >/dev/null
docker run -d --name "$N-db" --network "$N" -e POSTGRES_DB=tsi_cms -e POSTGRES_USER=tsi_admin -e POSTGRES_PASSWORD=sanity -e DB_ENCRYPTION_KEY="$OLD" \
  -v "$PWD/db:/docker-entrypoint-initdb.d:ro" postgres:15-alpine >/dev/null
timeout 90 bash -c "until docker logs $N-db 2>&1 | grep -q 'PostgreSQL init process complete' && docker exec $N-db pg_isready -h 127.0.0.1 -U tsi_admin -d tsi_cms >/dev/null; do sleep 2; done"
app "$OLD"
check "first admin created" curl -fsS -X POST "http://localhost:$PORT/api/v1/bootstrap/setup" -H 'Content-Type: application/json' \
  -d '{"_func":"initial_setup","email":"admin@rotate.test","name":"Admin","password":"Rotate-Test-Passw0rd!","setup_token":"boot"}'
check "sign-in works before" test "$(login)" = 200

# one value in every other encrypted column
q -v k="$OLD" >/dev/null <<'SQL'
INSERT INTO fiduciaries (id, name, primary_domain, email_enc, email_hmac, phone_enc) VALUES ('00000000-0000-0000-0000-0000000000f1', 'Org', 'rotate.test',
  encode(pgp_sym_encrypt('org@rotate.test', :'k'), 'base64'), encode(hmac('org@rotate.test', :'k', 'sha256'), 'hex'), encode(pgp_sym_encrypt('111', :'k'), 'base64'));
INSERT INTO apps (id, fiduciary_id, name, email_enc, phone_enc) VALUES ('00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-0000000000f1', 'App',
  encode(pgp_sym_encrypt('app@rotate.test', :'k'), 'base64'), encode(pgp_sym_encrypt('222', :'k'), 'base64'));
INSERT INTO webhook_configs (fiduciary_id, category, webhook_url, secret_enc, enabled) VALUES ('00000000-0000-0000-0000-0000000000f1', 'CONSENT', 'https://h.test', encode(pgp_sym_encrypt('hook-secret', :'k'), 'base64'), TRUE);
INSERT INTO nominations (fiduciary_id, user_id, nominee_name_enc, nominee_contact_enc, status) VALUES ('00000000-0000-0000-0000-0000000000f1', 'u1',
  encode(pgp_sym_encrypt('Nominee', :'k'), 'base64'), encode(pgp_sym_encrypt('333', :'k'), 'base64'), 'ACTIVE');
UPDATE operators SET mfa_secret_enc = encode(pgp_sym_encrypt('totp-secret', :'k'), 'base64');
SQL
read_all() { q -v k="$1" <<'SQL'
SELECT concat_ws(',', (SELECT pgp_sym_decrypt(decode(email_enc,'base64'), :'k') || ',' || pgp_sym_decrypt(decode(mfa_secret_enc,'base64'), :'k') FROM operators),
  (SELECT pgp_sym_decrypt(decode(email_enc,'base64'), :'k') || ',' || pgp_sym_decrypt(decode(phone_enc,'base64'), :'k') FROM fiduciaries WHERE primary_domain = 'rotate.test'),
  (SELECT pgp_sym_decrypt(decode(email_enc,'base64'), :'k') || ',' || pgp_sym_decrypt(decode(phone_enc,'base64'), :'k') FROM apps),
  (SELECT pgp_sym_decrypt(decode(secret_enc,'base64'), :'k') FROM webhook_configs),
  (SELECT pgp_sym_decrypt(decode(nominee_name_enc,'base64'), :'k') || ',' || pgp_sym_decrypt(decode(nominee_contact_enc,'base64'), :'k') FROM nominations));
SQL
}
BEFORE="$(read_all "$OLD")"
snapshot() { q -c "SELECT md5(string_agg(email_enc || email_hmac, ',' ORDER BY id::text)) FROM operators"; }
S="$(snapshot)"

rotate "$NEW" wrong-key-0123456789abcdef0123456789 >"$WORK/wrong.log" 2>&1
check "a wrong old key is refused" grep -q 'Wrong key' "$WORK/wrong.log"
check "  and nothing changed" test "$(snapshot)" = "$S"
rotate "$OLD" >"$WORK/same.log" 2>&1
check "the same key is refused" grep -q 'same as the current' "$WORK/same.log"

check "rotation succeeds" rotate "$NEW"
check "every value reads with the new key" test "$(read_all "$NEW")" = "$BEFORE"
check "the old key no longer reads them" bash -c "! docker exec $N-db psql -qAt -v ON_ERROR_STOP=1 -U tsi_admin -d tsi_cms -c \"SELECT pgp_sym_decrypt(decode(email_enc,'base64'),'$OLD') FROM operators\""
check "the database holds the new key" test "$(q -c "SELECT current_setting('app.enc_key')")" = "$NEW"
check "the keys are not in the database log" bash -c "! docker logs $N-db 2>&1 | grep -qE 'new-key-fedcba|wrong-key-0123'"
app "$NEW"
check "sign-in works with the new key" test "$(login)" = 200

[ "$FAILED" = 0 ] && echo "All checks passed." || { echo "Some checks failed."; tail -n 5 "$WORK"/*.log; }
exit "$FAILED"
