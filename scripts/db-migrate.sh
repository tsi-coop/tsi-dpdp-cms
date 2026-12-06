#!/usr/bin/env bash
# Applies the database migrations from a starting number onwards (Docker installs).
#
#   ./scripts/db-migrate.sh 29          applies db/29_*.sql and every later script
#   ./scripts/db-migrate.sh 29 --yes    the same, without asking (for automation)
#
# It lists what it will run and asks first, stops the application, backs up the database, then applies the
# scripts in order and stops at the first error. The application is left stopped: deploy the new version
# yourself. To go back, use ./scripts/restore.sh <the backup it names> --live.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/db-common.sh"
MIGRATIONS_DIR="${MIGRATIONS_DIR:-$REPO_DIR/db}"
# Scripts from 18 on are documented as safe to run again; earlier ones are for new databases.
FIRST_ALLOWED=18

usage() { echo "Usage: $0 <starting number> [--yes]" >&2; exit 2; }
START="" YES=""
for arg in "$@"; do
  case "$arg" in
    --yes) YES=1 ;;
    *[!0-9]*|"") usage ;;
    *) [ -z "$START" ] || usage; START=$((10#$arg)) ;;
  esac
done
[ -n "$START" ] || usage
[ "$START" -ge "$FIRST_ALLOWED" ] || die "start at $FIRST_ALLOWED or later. For older databases follow docs/guides/production-deployment-guide.md."

FILES=()
while IFS= read -r f; do
  n="$(basename "$f")"; n="${n%%_*}"
  if [[ "$n" =~ ^[0-9]+$ ]] && [ $((10#$n)) -ge "$START" ]; then FILES+=("$f"); fi
done < <(find "$MIGRATIONS_DIR" -maxdepth 1 -name '*.sql' | sort -V)
[ ${#FILES[@]} -gt 0 ] || die "no migration numbered $START or later in $MIGRATIONS_DIR."

require_db
cat <<MSG

==================== DATABASE MIGRATION ====================
 Database : $DB_NAME (container $DB_CONTAINER)
 Scripts  :
$(for f in "${FILES[@]}"; do echo "   - $(basename "$f")"; done)
 What happens:
   1. the application is stopped (users cannot use it)
   2. the database is backed up to $BACKUP_DIR
   3. the scripts change the database, in this order
   4. the application stays stopped until you deploy
============================================================

MSG
[ -n "$YES" ] || confirm "This changes the database." MIGRATE

stop_app
take_backup "before_$START"

for f in "${FILES[@]}"; do
  echo "Applying $(basename "$f")..."
  if ! db_psql -q < "$f"; then
    cat >&2 <<MSG

!!!!!!!!!!!!!!!!!!!!!! MIGRATION FAILED !!!!!!!!!!!!!!!!!!!!!!
 Failed at: $(basename "$f")
 Earlier scripts stay applied, and this one may be partly applied.
 The application is still stopped. Either fix the cause and run
 this command again, or go back:
   ./scripts/restore.sh $SAVED_BACKUP --live
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
MSG
    exit 1
  fi
done

cat <<MSG

==================== MIGRATION COMPLETE ====================
 Applied ${#FILES[@]} script(s). The application is STOPPED.
 Next, deploy the new version. From a source checkout:
   docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build jetty_app
 With a published image:
   docker compose up -d jetty_app
 To go back instead:
   ./scripts/restore.sh $SAVED_BACKUP --live
 The backup holds personal data: keep it private.
============================================================
MSG
