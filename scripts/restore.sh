#!/usr/bin/env bash
# TSI DPDP CMS restore script.
#
# Default (safe): restores the backup into a throwaway Postgres container, applies
# the database encryption key, runs sanity checks, then discards it. The live
# deployment is never touched. Use it as a periodic restore drill.
#
# --live: restores into the real running database, after typed confirmation. It
# stops the application, backs up the current state, then replaces the 'public'
# schema with the backup in one transaction, so tables added since (for example by
# a migration) are removed, and a failure leaves the database as it was. Database
# settings are kept. The reports volume, if an archive is found/given, is moved
# aside into '.pre-restore-<ts>' and replaced. The application is left stopped.
#
# --extract-secrets <bundle.tar.gz.enc> <dir>: decrypts the secrets bundle into <dir>
# (.env, keystore.p12). Never overwrites anything in the live deployment.
#
# Usage:
#   ./scripts/restore.sh                      lists the backups
#   ./scripts/restore.sh <backup.sql[.gz]> [exports.tar.gz] [--live]
#   ./scripts/restore.sh --extract-secrets <bundle.tar.gz.enc> <dir>
#
# DB_ENCRYPTION_KEY (env var, scripts/backup.env, the repo .env, or the running app container) must be
# found: it is re-applied as the database's app.enc_key, which pg_dump does not carry over.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/db-common.sh" # also loads backup.env

DB_CONTAINER="${DB_CONTAINER:-tsi_dpdp_cms_db}"
POSTGRES_DB="${POSTGRES_DB:-tsi_cms}"
POSTGRES_USER="${POSTGRES_USER:-tsi_admin}"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:15-alpine}"
EXPORTS_VOLUME="${EXPORTS_VOLUME:-tsi-dpdp-cms_tsi_reports_data}"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

# ---- secrets extraction mode ----
if [ "${1:-}" = "--extract-secrets" ]; then
  BUNDLE="${2:-}"; OUTDIR="${3:-}"
  [ -f "$BUNDLE" ] && [ -n "$OUTDIR" ] || die "Usage: $0 --extract-secrets <bundle.tar.gz.enc> <dir>"
  if [ -z "${BACKUP_PASSPHRASE:-}" ] && [ -n "${BACKUP_PASSPHRASE_FILE:-}" ]; then
    BACKUP_PASSPHRASE="$(head -n1 "$BACKUP_PASSPHRASE_FILE")"
  fi
  if [ -z "${BACKUP_PASSPHRASE:-}" ]; then read -r -s -p "Passphrase: " BACKUP_PASSPHRASE; echo; fi
  mkdir -p "$OUTDIR"; chmod 700 "$OUTDIR"
  BACKUP_PASSPHRASE="$BACKUP_PASSPHRASE" openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BACKUP_PASSPHRASE -in "$BUNDLE" \
    | tar xzf - -C "$OUTDIR" || die "Decryption failed (wrong passphrase or corrupt bundle)."
  log "Secrets extracted to '$OUTDIR'. Copy .env / keystore.p12 into place yourself."
  exit 0
fi

BACKUP_FILE=""; UPLOADS_FILE=""; MODE=""
for arg in "$@"; do
  case "$arg" in
    --live) MODE="--live" ;;
    *.tar.gz) UPLOADS_FILE="$arg" ;;
    *) BACKUP_FILE="$arg" ;;
  esac
done
if [ $# -eq 0 ]; then
  echo "Usage: $0 <backup.sql[.gz]> [exports.tar.gz] [--live]"
  echo "Backups in $BACKUP_DIR (newest first):"
  ls -1t "$BACKUP_DIR"/*.sql "$BACKUP_DIR"/*.sql.gz 2>/dev/null || echo "  none"
  exit 0
fi
[ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ] || die "Usage: $0 <backup.sql[.gz]> [exports.tar.gz] [--live]"
[ -z "$UPLOADS_FILE" ] || [ -f "$UPLOADS_FILE" ] || die "exports file '$UPLOADS_FILE' not found."
read_backup() { case "$BACKUP_FILE" in *.gz) gunzip -c "$BACKUP_FILE" ;; *) cat "$BACKUP_FILE" ;; esac; }
read_backup | tail -n 10 | grep 'PostgreSQL database dump complete' >/dev/null || die "'$BACKUP_FILE' is not a complete database dump."

# Pick up the matching exports archive next to the dump.
if [ -z "$UPLOADS_FILE" ]; then
  B="$(basename "$BACKUP_FILE")"
  if [[ "$B" =~ ^tsi_dpdp_cms_([0-9]{8}_[0-9]{6})\.sql\.gz$ ]]; then
    C="$(cd "$(dirname "$BACKUP_FILE")" && pwd)/tsi_dpdp_cms_exports_${BASH_REMATCH[1]}.tar.gz"
    if [ -f "$C" ]; then UPLOADS_FILE="$C"; echo "Found matching exports archive: $C"; fi
  fi
fi

# DB_ENCRYPTION_KEY: env, else the repo .env.
if [ -z "${DB_ENCRYPTION_KEY:-}" ] && [ -f "$SCRIPT_DIR/../.env" ]; then
  DB_ENCRYPTION_KEY="$(grep -E '^DB_ENCRYPTION_KEY=' "$SCRIPT_DIR/../.env" | head -n1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' || true)"
fi
# Last resort: the key the running app container is using (covers installs that rely on the compose default).
if [ -z "${DB_ENCRYPTION_KEY:-}" ]; then
  DB_ENCRYPTION_KEY="$(docker exec "${APP_CONTAINER:-tsi_dpdp_cms_server}" printenv DB_ENCRYPTION_KEY 2>/dev/null || true)"
fi
[ -n "${DB_ENCRYPTION_KEY:-}" ] || die "DB_ENCRYPTION_KEY not found (checked the environment, ../.env and the running app container). Set it, then retry: without it the restored database cannot decrypt personal data."
case "$DB_ENCRYPTION_KEY" in *"'"*) die "DB_ENCRYPTION_KEY contains a single quote; set app.enc_key manually.";; esac

# $1=container $2=db $3=user
apply_enc_key() {
  docker exec -u postgres "$1" psql -U "$3" -d "$2" -v ON_ERROR_STOP=1 -q -c \
    "ALTER DATABASE \"$2\" SET app.enc_key = '${DB_ENCRYPTION_KEY}';" >/dev/null
}

run_checks() {
  local c="$1" db="$2" u="$3"
  log "Checking restored data in '$c'..."
  docker exec -u postgres "$c" psql -U "$u" -d "$db" -t -A -c \
    "SELECT 'tables: ' || count(*) FROM information_schema.tables WHERE table_schema='public';"
  for t in fiduciaries data_principal consent_policies consent_records audit_logs breach_incidents ropa_entries webhook_deliveries; do
    docker exec -u postgres "$c" psql -U "$u" -d "$db" -t -A -c "SELECT '$t: ' || count(*) || ' rows' FROM $t;" 2>/dev/null \
      || echo "  $t: table not found"
  done
  # app.enc_key must be live in a NEW session, as the app sees it.
  local got
  got="$(docker exec -u postgres "$c" psql -U "$u" -d "$db" -t -A -c "SELECT current_setting('app.enc_key', true) IS NOT NULL AND current_setting('app.enc_key', true) <> '';")"
  [ "$got" = "t" ] && echo "  app.enc_key: set" || { echo "  app.enc_key: MISSING" >&2; return 1; }
}

if [ "$MODE" = "--live" ]; then
  require_db
  # The running container knows the real names; backup.env or the defaults may not match them.
  POSTGRES_DB="$DB_NAME"
  POSTGRES_USER="$(docker exec "$DB_CONTAINER" printenv POSTGRES_USER)"
  echo "!! This REPLACES the LIVE '$POSTGRES_DB' database in '$DB_CONTAINER'"
  echo "!! using: $BACKUP_FILE"
  echo "!! EVERYTHING written to the database since that backup is removed. The current state is backed up first."
  if [ -n "$UPLOADS_FILE" ]; then
    echo "!! It will also REPLACE the contents of volume '$EXPORTS_VOLUME' with: $UPLOADS_FILE"
    echo "!! (current contents are moved to '.pre-restore-<timestamp>' inside the volume, not deleted)"
  else
    echo "!! No exports archive found/given - volume '$EXPORTS_VOLUME' is left untouched."
  fi
  echo "!! The application is stopped and stays stopped."
  confirm "" RESTORE

  stop_app
  take_backup before_restore

  log "Restoring into live database '$POSTGRES_DB'..."
  { echo 'SET client_min_messages = warning;'
    echo 'DROP SCHEMA public CASCADE;'
    echo 'CREATE SCHEMA public AUTHORIZATION pg_database_owner;'
    echo "COMMENT ON SCHEMA public IS 'standard public schema';"
    echo 'GRANT USAGE ON SCHEMA public TO PUBLIC;'
    read_backup
  } | db_psql -q --single-transaction >/dev/null || die "restore failed and was rolled back; the database is unchanged."
  apply_enc_key "$DB_CONTAINER" "$POSTGRES_DB" "$POSTGRES_USER"
  run_checks "$DB_CONTAINER" "$POSTGRES_DB" "$POSTGRES_USER"

  # A restore drops the application account's rights (see app-account.sql): grant them again if the account exists.
  APP_DB_USER="${APP_DB_USER:-tsi_app}"
  if [ "$(db_psql -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$APP_DB_USER'")" = "1" ]; then
    log "Granting '$APP_DB_USER' its rights again..."
    db_psql -q -v app_user="$APP_DB_USER" -v owner="$POSTGRES_USER" < "$SCRIPT_DIR/app-account.sql" >/dev/null
  fi

  if [ -n "$UPLOADS_FILE" ]; then
    docker volume inspect "$EXPORTS_VOLUME" >/dev/null 2>&1 || die "volume '$EXPORTS_VOLUME' does not exist."
    RTS="$(date +%Y%m%d_%H%M%S)"
    UDIR="$(cd "$(dirname "$UPLOADS_FILE")" && pwd)"; UBASE="$(basename "$UPLOADS_FILE")"
    log "Moving aside current volume contents into '.pre-restore-${RTS}'..."
    docker run --rm -v "${EXPORTS_VOLUME}:/data" alpine sh -c "
      set -e; mkdir -p /data/.pre-restore-${RTS}
      for f in /data/*; do [ -e \"\$f\" ] || continue
        case \"\$(basename \"\$f\")\" in .pre-restore-*) continue ;; esac
        mv \"\$f\" /data/.pre-restore-${RTS}/; done"
    log "Extracting exports archive..."
    docker run --rm -v "${EXPORTS_VOLUME}:/data" -v "${UDIR}:/backup:ro" alpine tar xzf "/backup/${UBASE}" -C /data
    docker run --rm -v "${EXPORTS_VOLUME}:/data:ro" alpine sh -c 'echo "  files in volume: $(find /data -type f -not -path "/data/.pre-restore-*" | wc -l)"'
  fi
  log "Live restore complete. The application is STOPPED. State before this restore: $SAVED_BACKUP"
  log "If the backup matches the deployed version: docker compose start jetty_app. If it is older, deploy the older image first."
else
  CHK="tsi_dpdp_cms_restore_check"
  docker rm -f "$CHK" >/dev/null 2>&1 || true
  UCHK=""
  cleanup() { docker rm -f "$CHK" >/dev/null 2>&1 || true; [ -z "$UCHK" ] || rm -rf "$UCHK"; }
  trap cleanup EXIT

  log "Starting throwaway Postgres '$CHK'..."
  docker run -d --name "$CHK" -e POSTGRES_DB=verify -e POSTGRES_USER="$POSTGRES_USER" -e POSTGRES_PASSWORD=verify "$POSTGRES_IMAGE" >/dev/null
  for _ in $(seq 1 30); do
    # the entrypoint restarts postgres once after init; wait for a real query to succeed
    docker exec "$CHK" psql -U "$POSTGRES_USER" -d verify -tAc "select 1" >/dev/null 2>&1 && break
    sleep 1
  done
  sleep 2

  log "Restoring '$BACKUP_FILE' into it..."
  read_backup | docker exec -i "$CHK" psql -U "$POSTGRES_USER" -d verify -v ON_ERROR_STOP=1 -q >/dev/null
  apply_enc_key "$CHK" verify "$POSTGRES_USER"
  run_checks "$CHK" verify "$POSTGRES_USER"
  log "Recomputing the audit chain in the restored copy..."
  CHAIN_OUT="$("$SCRIPT_DIR/verify-audit-chain.sh" --container "$CHK" --db verify --user "$POSTGRES_USER" 2>&1)" && CHAIN_RC=0 || CHAIN_RC=$?
  echo "$CHAIN_OUT" | sed -n '/^rows checked/,$p' | sed 's/^/  /'
  echo "$CHAIN_OUT" | grep '^BREAK' | sed 's/^/  /' || true
  [ "$CHAIN_RC" -eq 0 ] || die "the audit chain in this backup is not intact (see above). Do not restore it live without finding out why."

  if [ -n "$UPLOADS_FILE" ]; then
    UCHK="$(mktemp -d)"
    tar xzf "$UPLOADS_FILE" -C "$UCHK"
    echo "  exports archive files: $(find "$UCHK" -type f | wc -l)"
  else
    log "No exports archive found/given - skipping."
  fi
  log "Verification complete - backup is restorable. Throwaway container discarded, live deployment untouched."
fi
