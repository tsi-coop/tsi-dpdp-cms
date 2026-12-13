#!/usr/bin/env bash
# TSI DPDP CMS software bill of materials (SBOM) and vulnerability report.
#
# Lists what is inside the application image (OS packages, Jetty, Java libraries)
# and the database image, and reports the known vulnerabilities in them. Run it
# from time to time and decide whether to upgrade. It changes nothing.
#
# Usage:
#   mvn clean package
#   ./scripts/sbom.sh                   # builds an image from this checkout and scans it
#   ./scripts/sbom.sh --pull            # same, on the newest base and database images
#   ./scripts/sbom.sh --image <name>    # scans an image you already have
#
# Needs Docker and internet access (for the scanner and its vulnerability database).
# Settings: SEVERITY (default HIGH,CRITICAL), REPORT_DIR (default sbom-reports/<date>).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Pinned by digest, because Trivy releases were tampered with in March 2026. Before
# changing it, check https://github.com/aquasecurity/trivy/security/advisories
TRIVY_IMAGE="aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
CACHE_VOLUME="tsi-sbom-trivy-cache"
SEVERITY="${SEVERITY:-HIGH,CRITICAL}"
REPORT_DIR="${REPORT_DIR:-$ROOT/sbom-reports/$(date +%Y-%m-%d)}"

PULL=false
APP_IMAGE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pull) PULL=true ;;
    --image) APP_IMAGE="${2:?--image needs an image name}"; shift ;;
    -h|--help) sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "ERROR: unknown option '$1'. See --help." >&2; exit 1 ;;
  esac
  shift
done

command -v docker >/dev/null || { echo "ERROR: Docker is needed." >&2; exit 1; }

DB_IMAGE="$(sed -n 's/^ *image: *\(postgres:[^ ]*\).*/\1/p' "$ROOT/docker-compose.yml" | head -1)"
[ -n "$DB_IMAGE" ] || { echo "ERROR: no postgres image found in docker-compose.yml." >&2; exit 1; }

if [ -z "$APP_IMAGE" ]; then
  [ -f "$ROOT/target/tsi_dpdp_cms.war" ] || { echo "ERROR: build the WAR first: mvn clean package" >&2; exit 1; }
  APP_IMAGE="tsi-dpdp-cms:sbom"
  echo "Building $APP_IMAGE from this checkout..."
  build_args=(-q -t "$APP_IMAGE")
  [ "$PULL" = true ] && build_args+=(--pull)
  docker build "${build_args[@]}" "$ROOT" >/dev/null
fi

if [ "$PULL" = true ] || ! docker image inspect "$DB_IMAGE" >/dev/null 2>&1; then
  docker pull -q "$DB_IMAGE" >/dev/null
fi

mkdir -p "$REPORT_DIR"
WORK="$(mktemp -d "$REPORT_DIR/.work.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# The scanner reads saved files. It gets no Docker socket, no source and no secrets.
trivy() {
  docker run --rm -v "$CACHE_VOLUME:/root/.cache/trivy" -v "$WORK:/work:ro" "$TRIVY_IMAGE" "$@"
}

# One line per finding: severity, package, installed version, fixed version, id.
TEMPLATE='{{ range . }}{{ range .Vulnerabilities }}{{ .Severity }}{{ "\t" }}{{ .PkgName }}{{ "\t" }}{{ .InstalledVersion }}{{ "\t" }}{{ .FixedVersion }}{{ "\t" }}{{ .VulnerabilityID }}{{ "\n" }}{{ end }}{{ end }}'

# Groups the findings by package, worst first.
by_package() {
  sort -u | awk -F'\t' '
    NF >= 5 {
      key = $2 FS $3
      count[key]++
      if ($1 == "CRITICAL") critical[key]++
      if ($4 == "") nofix[key]++
      else {
        n = split($4, v, ", ")
        for (i = 1; i <= n; i++)
          if (index(", " fixed[key] ", ", ", " v[i] ", ") == 0) fixed[key] = fixed[key] (fixed[key] ? ", " : "") v[i]
      }
      ids[key] = ids[key] (ids[key] ? " " : "") $5
    }
    END {
      for (key in count) {
        split(key, p, FS)
        printf "%d\t%d\t%s %s\n", critical[key], count[key], p[1], p[2]
        printf "%d\t%d\t    fixed in: %s%s\n", critical[key], count[key], (fixed[key] ? fixed[key] : "no fix yet"), (fixed[key] && nofix[key] ? " (some have no fix yet)" : "")
        printf "%d\t%d\t    findings: %d, critical: %d (%s)\n", critical[key], count[key], count[key], critical[key], ids[key]
      }
    }' | sort -s -t"$(printf '\t')" -k1,1nr -k2,2nr | cut -f3-
}

SUMMARY="$REPORT_DIR/summary.txt"
{
  echo "TSI DPDP CMS vulnerability summary, $(date '+%Y-%m-%d %H:%M')"
  echo "Severity: $SEVERITY"
} > "$SUMMARY"

scan() { # name image
  local name="$1" image="$2" findings
  echo "Scanning $image..."
  docker save -o "$WORK/$name.tar" "$image"
  trivy image --quiet --input "/work/$name.tar" --format cyclonedx > "$REPORT_DIR/$name.cdx.json"
  cp "$REPORT_DIR/$name.cdx.json" "$WORK/$name.cdx.json"
  findings="$(trivy sbom --quiet --scanners vuln --severity "$SEVERITY" --format template --template "$TEMPLATE" "/work/$name.cdx.json")"
  rm -f "$WORK/$name.tar"
  {
    echo
    echo "== $name: $image"
    docker image inspect "$image" --format '{{range .Config.Env}}{{println .}}{{end}}' \
      | grep -E '^(JAVA_VERSION|JETTY_VERSION|PG_VERSION)=' || true
    echo
    if [ -z "$findings" ]; then echo "No findings."; else printf '%s\n' "$findings" | by_package; fi
  } >> "$SUMMARY"
}

scan app "$APP_IMAGE"
scan database "$DB_IMAGE"

cat >> "$SUMMARY" <<'NOTE'

The scanner may not check the Java runtime itself. Compare JAVA_VERSION above with
the latest Java update release.

"stdlib" and "golang.org/x" are inside Go programs that come with the base images
(pebble, gosu). Only a newer base image changes them.
NOTE

echo
cat "$SUMMARY"
echo
echo "Saved in $REPORT_DIR: summary.txt, app.cdx.json, database.cdx.json"
