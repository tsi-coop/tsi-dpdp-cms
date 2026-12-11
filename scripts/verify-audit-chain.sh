#!/usr/bin/env bash
# Recomputes the audit ledger's hash chain from the database and says whether it is intact.
# Read-only: it changes nothing in the database. The check itself is scripts/audit-chain-check.sql.
#
# Usage:
#   ./scripts/verify-audit-chain.sh                 checks the live database (DB_CONTAINER)
#   ./scripts/verify-audit-chain.sh --show 5        also walks through the first 5 rows step by step
#   ./scripts/verify-audit-chain.sh --container <name> [--db <name>] [--user <name>]
#                                                   checks another Postgres container, such as a restore drill
#
# Exit code: 0 intact, 1 broken, 2 could not run.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/db-common.sh"

SHOW=0; CONTAINER="$DB_CONTAINER"; DB=""; DBUSER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --show) SHOW="${2:-}"; shift 2 ;;
    --container) CONTAINER="${2:-}"; shift 2 ;;
    --db) DB="${2:-}"; shift 2 ;;
    --user) DBUSER="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$SHOW" =~ ^[0-9]+$ ]] || { echo "--show needs a number." >&2; exit 2; }
[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = "true" ] || { echo "Container '$CONTAINER' is not running." >&2; exit 2; }
[ -n "$DB" ] || DB="$(docker exec "$CONTAINER" printenv POSTGRES_DB)"
[ -n "$DBUSER" ] || DBUSER="$(docker exec "$CONTAINER" printenv POSTGRES_USER)"

echo "Audit chain check: database '$DB' in '$CONTAINER'"
OUT="$(docker exec -i "$CONTAINER" psql -X -q -At -U "$DBUSER" -d "$DB" -v ON_ERROR_STOP=1 -v show="$SHOW" < "$SCRIPT_DIR/audit-chain-check.sql" 2>&1)" \
  || { echo "$OUT" >&2; echo "The check could not run." >&2; exit 2; }
echo "$OUT"
case "$OUT" in
  *"RESULT: INTACT"*) exit 0 ;;
  *"RESULT: BROKEN"*) exit 1 ;;
  *) echo "No result was produced." >&2; exit 2 ;;
esac
