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

profile="$(mktemp -t zhiyuwaf-coverage.XXXXXX)"
report="$(mktemp -t zhiyuwaf-coverage-report.XXXXXX)"
test_log="$(mktemp -t zhiyuwaf-coverage-test.XXXXXX)"
trap 'rm -f "$profile" "$report" "$test_log"' EXIT

# Repo-wide floor: catches a regression anywhere, including packages that have
# no dedicated floor below.
total_floor=35

# Packages that are kept out of the repo-wide total. The netfilter backend talks
# to the kernel over netlink and only runs with NET_ADMIN, so an unprivileged
# runner measures its sandbox rather than the code; macOS, where the package has
# no tests at all, measures nothing. Dropping it from both the numerator and the
# denominator keeps the total comparable on every platform the gate runs on.
excluded_packages=(
  "zhiyuwaf/internal/firewall/nftables"
)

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
# The output is captured rather than discarded: when the run itself fails, the
# reason has to be visible, and the gate can only report on a profile that was
# actually written.
if ! CGO_ENABLED=1 go test -count=1 -covermode=atomic -coverprofile="$profile" ./... >"$test_log" 2>&1; then
  echo "coverage run failed; last lines of the test output:"
  tail -n 40 "$test_log"
  # Name the failing test (and the package) in the annotation: the run output
  # itself is only visible in the job log.
  detail="$(grep -E '^(--- FAIL|panic:|FAIL)' "$test_log" | head -n 6 || true)"
  if [ -z "$detail" ]; then
    detail="$(grep -v '^[[:space:]]*$' "$test_log" | tail -n 6 || true)"
  fi
  detail="${detail//'%'/'%25'}"
  detail="${detail//$'\r'/}"
  detail="${detail//$'\n'/'%0A'}"
  echo "::error title=coverage test run failed::${detail}"
  exit 1
fi

# The profile stores "numStmt count" per basic block, which lets us aggregate
# real statement coverage per package instead of averaging function percentages.
# The repo-wide total is the statement-weighted aggregate over the same blocks,
# so it is computed in this single pass as well.
awk -v exclude="$(printf '%s,' "${excluded_packages[@]}")" '
    BEGIN {
      n = split(exclude, name, ",")
      for (i = 1; i <= n; i++) skipped[name[i]] = 1
    }
    NR > 1 {
      split($1, location, ":")
      parts = split(location[1], path, "/")
      pkg = ""
      for (i = 1; i < parts; i++) pkg = pkg (i > 1 ? "/" : "") path[i]
      if (pkg in skipped) next
      statements[pkg] += $2
      if ($3 + 0 > 0) covered[pkg] += $2
      total_statements += $2
      if ($3 + 0 > 0) total_covered += $2
    }
    END {
      for (pkg in statements) printf "%s %.2f\n", pkg, 100 * covered[pkg] / statements[pkg]
      printf "%s %.2f\n", "repo-wide-total", 100 * total_covered / total_statements
    }' "$profile" > "$report"

package_percent() {
  awk -v pkg="$1" '$1 == pkg { print $2; exit }' "$report"
}

total="$(package_percent repo-wide-total)"

# Every row is printed as it is evaluated and collected into one report string.
# When the gate fails, the same text is published as a check annotation, so the
# reason is readable without downloading the job log.
status=0
table=""
failures=""

row() {
  local kind="$1" label="$2" value="$3" min="$4" line
  printf -v line '%-4s %-34s %6s%%  (floor %s%%)' "$kind" "$label" "$value" "$min"
  printf '%s\n' "$line"
  table="${table}${table:+%0A}${line}"
  if [ "$kind" = "FAIL" ]; then
    failures="${failures}${failures:+%0A}${line}"
    status=1
  fi
}

if awk -v got="$total" -v min="$total_floor" 'BEGIN { exit !(got + 0 >= min + 0) }'; then
  row ok "repo-wide total" "$total" "$total_floor"
else
  row FAIL "repo-wide total" "$total" "$total_floor"
fi

for entry in "${critical_floors[@]}"; do
  # shellcheck disable=SC2086
  set -- $entry
  pkg="$1"
  min="$2"
  pct="$(package_percent "$pkg")"

  if [ -z "$pct" ]; then
    row FAIL "$pkg" "none" "$min"
    continue
  fi

  if awk -v got="$pct" -v min="$min" 'BEGIN { exit !(got + 0 >= min + 0) }'; then
    row ok "$pkg" "$pct" "$min"
  else
    row FAIL "$pkg" "$pct" "$min"
  fi
done

if [ "$status" -ne 0 ]; then
  echo "coverage gate failed" >&2
  echo "::error title=coverage gate failed::${failures}"
  echo "::notice title=coverage report::${table}"
fi
exit "$status"
