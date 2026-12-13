#!/usr/bin/env bash
# Changes DB_ENCRYPTION_KEY: re-encrypts the stored values with a new key. The application is stopped and stays stopped.
#
#   NEW_DB_ENCRYPTION_KEY=$(openssl rand -hex 32) ./scripts/rotate-db-key.sh
#
# Without NEW_DB_ENCRYPTION_KEY it asks for it. Save the new key before you run this. OLD_DB_ENCRYPTION_KEY is only needed
# if the key the database holds is not the one the data was encrypted with.
#
# Database on another server: stop the application and take a backup yourself, then run with
#   PSQL="psql 'host=<db-host> user=<superuser> dbname=<db> sslmode=require'" ./scripts/rotate-db-key.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/db-common.sh"

NEW="${NEW_DB_ENCRYPTION_KEY:-}"
if [ -z "$NEW" ]; then read -r -s -p "New DB_ENCRYPTION_KEY: " NEW; echo; fi
[ "${#NEW}" -ge 32 ] || die "the new key must be at least 32 characters (openssl rand -hex 32)."
case "$NEW" in *[!A-Za-z0-9+/=_.-]*) die "use only letters, digits and + / = _ . - in the new key." ;; esac
OLD="${OLD_DB_ENCRYPTION_KEY:-}"
OLD_ESCAPED="${OLD//\\/\\\\}"; OLD_ESCAPED="${OLD_ESCAPED//\'/\\\'}"

sql() {
  printf "\\\\set new_key '%s'\n" "$NEW"
  [ -z "$OLD" ] || printf "\\\\set old_key '%s'\n" "$OLD_ESCAPED"
  cat "$SCRIPT_DIR/rotate-db-key.sql"
}

if [ -n "${PSQL:-}" ]; then
  echo "Is the application stopped, and have you a backup? Using: $PSQL"
  confirm "" ROTATE
  sql | eval "$PSQL -X -q -v ON_ERROR_STOP=1" || die "nothing was changed."
else
  require_db
  echo "This re-encrypts the stored values in '$DB_NAME' with the new key. The application is stopped and stays stopped."
  echo "Save the new key first: without it the data cannot be read."
  confirm "" ROTATE
  stop_app
  take_backup before_key_rotation
  sql | db_psql -q || die "nothing was changed. The application is stopped; start it with: docker start $APP_CONTAINER"
fi

cat <<'DONE'

The data is now encrypted with the new key. The application cannot read it until you do this:
  1. Set DB_ENCRYPTION_KEY in .env to the new key.
  2. Recreate the containers: docker compose up -d   (docker start would keep the old key)
Keep the old key for as long as you keep backups taken before now.
DONE
