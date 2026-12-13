#!/usr/bin/env bash
# Builds web/vendor/tailwind.css, the stylesheet every page loads, from the class
# names used under web/. Run it after adding or changing classes in a page, and
# commit the result. Needs Node.js (npx) and, the first time, internet access.
#
# Usage:
#   ./scripts/build-css.sh           # rebuild the stylesheet
#   ./scripts/build-css.sh --check   # change nothing; fail if it is out of date,
#                                    # or a file in web/vendor/ does not match its hash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

TAILWIND="tailwindcss@3.4.17"
CSS="web/vendor/tailwind.css"
SUMS="web/vendor/SHA256SUMS"

CHECK=false
case "${1:-}" in
  "") ;;
  --check) CHECK=true ;;
  -h|--help) sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "ERROR: unknown option '$1'. See --help." >&2; exit 1 ;;
esac

command -v npx >/dev/null || { echo "ERROR: Node.js (npx) is needed." >&2; exit 1; }

OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT
npx --yes "$TAILWIND" -c scripts/css/tailwind.config.js -i scripts/css/input.css -o "$OUT" --minify 2>/dev/null \
  || { echo "ERROR: the Tailwind build failed. Run the npx command in this script to see why." >&2; exit 1; }
[ -s "$OUT" ] || { echo "ERROR: the build produced an empty stylesheet." >&2; exit 1; }

if [ "$CHECK" = true ]; then
  cmp -s "$OUT" "$CSS" || { echo "OUT OF DATE: $CSS. Run ./scripts/build-css.sh" >&2; exit 1; }
  (cd web/vendor && sha256sum --quiet -c SHA256SUMS) || { echo "A file in web/vendor/ does not match $SUMS." >&2; exit 1; }
  echo "OK: $CSS is up to date and web/vendor/ matches its hashes."
else
  cp "$OUT" "$CSS"
  chmod 644 "$CSS"
  (cd web/vendor && sha256sum ./*.css ./*.js > SHA256SUMS)
  echo "Built $CSS ($(wc -c < "$CSS") bytes) and updated $SUMS."
fi
