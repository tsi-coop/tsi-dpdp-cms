# Shared by db-migrate.sh and restore.sh. Source it; do not run it.
#
# Settings (environment variables, or backup.env beside this file): DB_CONTAINER, APP_CONTAINER, LOCAL_BACKUP_DIR.
# The database name and user are read inside the database container, so .env is never sourced.

DB_CONTAINER="${DB_CONTAINER:-tsi_dpdp_cms_db}"
APP_CONTAINER="${APP_CONTAINER:-tsi_dpdp_cms_server}"
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPTS_DIR")"
if [ -f "$SCRIPTS_DIR/backup.env" ]; then set -a; source "$SCRIPTS_DIR/backup.env"; set +a; fi
BACKUP_DIR="${LOCAL_BACKUP_DIR:-$HOME/tsi-dpdp-cms-backups}"

die() { echo "ERROR: $*" >&2; exit 1; }

# psql inside the database container; extra arguments go to psql.
db_psql() { docker exec -i "$DB_CONTAINER" sh -c 'exec psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 "$@"' psql "$@"; }

require_db() {
  [ "$(docker inspect -f '{{.State.Running}}' "$DB_CONTAINER" 2>/dev/null)" = "true" ] || die "database container '$DB_CONTAINER' is not running."
  DB_NAME="$(docker exec "$DB_CONTAINER" printenv POSTGRES_DB)" || die "POSTGRES_DB is not set in '$DB_CONTAINER'."
}

stop_app() {
  if [ "$(docker inspect -f '{{.State.Running}}' "$APP_CONTAINER" 2>/dev/null)" = "true" ]; then
    echo "Stopping the application ($APP_CONTAINER)..."
    docker stop "$APP_CONTAINER" >/dev/null
  else
    echo "Application container '$APP_CONTAINER' is not running. Make sure nothing else is writing to the database."
  fi
}

# Dumps the database to BACKUP_DIR and sets SAVED_BACKUP (not BACKUP_FILE: restore.sh keeps its input there). $1 = label used in the file name.
take_backup() {
  mkdir -p "$BACKUP_DIR"
  SAVED_BACKUP="$BACKUP_DIR/${DB_NAME}_$1_$(date +%Y%m%d_%H%M%S).sql.gz"
  echo "Backing up '$DB_NAME'..."
  ( umask 077
    docker exec "$DB_CONTAINER" sh -c 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' | gzip > "$SAVED_BACKUP.part" ) \
    || die "backup failed; nothing was changed."
  is_complete_dump "$SAVED_BACKUP.part" || die "backup is incomplete ($SAVED_BACKUP.part); nothing was changed."
  mv "$SAVED_BACKUP.part" "$SAVED_BACKUP"
  echo "Backup written: $SAVED_BACKUP"
}

is_complete_dump() { gzip -t "$1" 2>/dev/null && gunzip -c "$1" | tail -n 10 | grep -q 'PostgreSQL database dump complete'; }

# $1 = question, $2 = the word that must be typed.
confirm() {
  local answer
  read -r -p "$1 Type $2 to continue: " answer || true
  [ "$answer" = "$2" ] || { echo "Aborted. Nothing was changed."; exit 1; }
}
