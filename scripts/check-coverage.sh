#!/usr/bin/env bash
# Enforces tiered coverage floors so a change cannot silently shrink test
# coverage of the security-critical packages, or of the repository as a whole.
#
# It runs the full test suite once with a coverage profile and derives both the
# repo-wide total and per-package percentages from that single profile, so the
# gate costs one test run rather than one per threshold.
#
# Usage: scripts/check-coverage.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

profile="$(mktemp -t zhiyu-waf-coverage.XXXXXX)"
report="$(mktemp -t zhiyu-waf-coverage-report.XXXXXX)"
trap 'rm -f "$profile" "$report"' EXIT

# Repo-wide floor: catches a regression anywhere, including packages that have
# no dedicated floor below.
total_floor=35

# Per-package floors for the security-critical path. Each value sits a few
# points below the measured coverage so normal churn is not blocked, while a
# real drop fails the build.
critical_floors=(
  "zhiyuwaf/internal/core 75"
  "zhiyuwaf/internal/normalize 80"
  "zhiyuwaf/internal/risk 85"
  "zhiyuwaf/internal/v2 85"
  "zhiyuwaf/internal/geo 85"
  "zhiyuwaf/internal/engine/builtin 85"
  "zhiyuwaf/internal/threatintel 90"
  "zhiyuwaf/internal/acme 90"
  "zhiyuwaf/internal/behavior 90"
  "zhiyuwaf/internal/clientip 90"
)

echo "==> Running the test suite once to build a coverage profile"
CGO_ENABLED=1 go test -count=1 -covermode=atomic -coverprofile="$profile" ./... >/dev/null

# The profile stores "numStmt count" per basic block, which lets us aggregate
# real statement coverage per package instead of averaging function percentages.
awk 'NR > 1 {
       split($1, location, ":")
       parts = split(location[1], path, "/")
       pkg = ""
       for (i = 1; i < parts; i++) pkg = pkg (i > 1 ? "/" : "") path[i]
       statements[pkg] += $2
       if ($3 + 0 > 0) covered[pkg] += $2
     }
     END {
       for (pkg in statements) printf "%s %.2f\n", pkg, 100 * covered[pkg] / statements[pkg]
     }' "$profile" > "$report"

total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub(/%/, "", $NF); print $NF}')"

package_percent() {
  awk -v pkg="$1" '$1 == pkg { print $2; exit }' "$report"
}

status=0

if awk -v got="$total" -v min="$total_floor" 'BEGIN { exit !(got + 0 >= min + 0) }'; then
  printf 'ok   %-34s %6s%%  (floor %s%%)\n' "repo-wide total" "$total" "$total_floor"
else
  printf 'FAIL %-34s %6s%%  (floor %s%%)\n' "repo-wide total" "$total" "$total_floor"
  status=1
fi

for entry in "${critical_floors[@]}"; do
  # shellcheck disable=SC2086
  set -- $entry
  pkg="$1"
  min="$2"
  pct="$(package_percent "$pkg")"

  if [ -z "$pct" ]; then
    printf 'FAIL %-34s %6s   (floor %s%%)\n' "$pkg" "none" "$min"
    status=1
    continue
  fi

  if awk -v got="$pct" -v min="$min" 'BEGIN { exit !(got + 0 >= min + 0) }'; then
    printf 'ok   %-34s %6s%%  (floor %s%%)\n' "$pkg" "$pct" "$min"
  else
    printf 'FAIL %-34s %6s%%  (floor %s%%)\n' "$pkg" "$pct" "$min"
    status=1
  fi
done

if [ "$status" -ne 0 ]; then
  echo "coverage gate failed" >&2
fi
exit "$status"
