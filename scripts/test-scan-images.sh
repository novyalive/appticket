#!/usr/bin/env bash
# Tests what stops a release for known vulnerabilities: the rules (scripts/scan-verdict.sh) on
# reports written here, with invented vulnerabilities, and then the scan itself
# (scripts/scan-images.sh) on images made for it (scripts/vulnerable-image.sh): only the scanner's
# database comes from outside.
#
# Usage:
#   bash scripts/test-scan-images.sh
#
# Needs what the two scripts need, and docker with a builder that writes the OCI format for two
# platforms (docker/setup-buildx-action).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export EXCEPTIONS="$work/exceptions.json" TODAY=2000-06-15
# The annotations are tested apart, and are not for this run's own page.
unset GITHUB_ACTIONS
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"

# finding ID PACKAGE SEVERITY STATE [FIX]: a vulnerability in version 1.0 of PACKAGE, as Grype says it.
finding() {
  jq -n --arg id "$1" --arg package "$2" --arg severity "$3" --arg state "$4" --arg fix "${5:-}" '{
    vulnerability: {id: $id, severity: $severity, fix: {state: $state, versions: [$fix | select(. != "")]}},
    artifact: {name: $package, version: "1.0"}}'
}
# report NAME [FINDING...]: the report of an image, NAME being its name and architecture.
report() {
  local name=$1
  shift
  printf '%s\n' "$@" | jq -s '{matches: ., distro: {name: "debian", version: "13"},
    descriptor: {name: "grype", db: {status: {valid: true}}}}' > "$work/$name.json"
}
# exception VULNERABILITY PACKAGE UNTIL: an exceptions file with one.
exception() {
  jq -n --arg vulnerability "$1" --arg package "$2" --arg until "$3" \
    '[{$vulnerability, $package, $until, reason: "the product does not use it"}]' > "$EXCEPTIONS"
}

# What the next cases run, and its status and output.
script=scan-verdict.sh
run() {
  status=0
  output=$(bash "$root/scripts/$script" "$@" 2>&1) || status=$?
}
says() {
  local text
  for text in "$@"; do
    [[ "$output" == *"$text"* ]] || problem "does not say '$text'"
  done
}
# ends STATUS CASE: closes the case, with what the script said when it is not as expected.
ends() {
  [ "$status" -eq "$1" ] || problem "status $status, not $1"
  [ -z "$problems" ] || problem "it said: $output"
  finish "$2"
}

fixed=$(finding CVE-2000-0001 libexample1 High fixed 1.1)
echo '[]' > "$EXCEPTIONS"

report hd-core.amd64
run "$work/hd-core.amd64.json"
says "Nothing in the images stops a release"
ends 0 "no vulnerability"

report hd-core.amd64 "$fixed"
report hd-core.arm64 "$fixed"
report hd-zabbix.arm64 "$fixed"
run "$work/hd-core.amd64.json" "$work/hd-core.arm64.json" "$work/hd-zabbix.arm64.json"
says "high " "CVE-2000-0001" "libexample1 1.0, fixed in 1.1, in hd-core (amd64, arm64), hd-zabbix (arm64)" \
  "These stop the release"
ends 1 "one of high severity with a fix stops, saying package, version, fix and images"

report hd-core.amd64 "$(finding CVE-2000-0002 libexample1 Critical fixed 1.1)"
run "$work/hd-core.amd64.json"
says "critical " "CVE-2000-0002"
ends 1 "one of critical severity with a fix stops"

report hd-core.amd64 "$(finding CVE-2000-0003 libexample1 High fixed)"
run "$work/hd-core.amd64.json"
says "fixed in a later version"
ends 1 "a fix without its version is a fix"

report hd-core.amd64 "$(finding CVE-2000-0004 liba High not-fixed)" \
  "$(finding CVE-2000-0005 libb Critical wont-fix)" "$(finding CVE-2000-0006 libc High unknown)" \
  "$(finding CVE-2000-0007 libd Medium fixed 1.1)" "$(finding CVE-2000-0008 libe Unknown not-fixed)"
run "$work/hd-core.amd64.json"
says "liba 1.0, no fix" "libb 1.0, no fix" "libc 1.0, no fix" "libd 1.0, fixed in 1.1" \
  "libe 1.0, no fix" "Nothing in the images stops a release"
ends 0 "those without a fix or below high are listed and stop nothing"

report hd-core.amd64 "$(finding CVE-2000-0008 libe Unknown fixed 1.1)"
export GITHUB_ACTIONS=true
run "$work/hd-core.amd64.json"
unset GITHUB_ACTIONS
says $'without a severity yet: look at them, they stop nothing:\n  unknown ' "libe 1.0, fixed in 1.1" \
  "::warning title=A fix without a severity yet, to look at::unknown" "Nothing in the images stops a release"
if [[ "$output" == *"Listed only"* ]]; then problem "it is among those without a fix or below high"; fi
ends 0 "one with a fix and no severity yet stops nothing and is shown apart"

for severity in HIGH Important ""; do
  report hd-core.amd64 "$(finding CVE-2000-0009 libf "$severity" fixed 1.1)"
  run --show "$work/hd-core.amd64.json"
  says "a severity that is not one of the scanner's: \"$severity\""
  ends 1 "a severity that is not one of the scanner's is refused, '$severity'"
done

# The exceptions.
report hd-core.amd64 "$fixed"
exception CVE-2000-0001 libexample1 2000-06-15
run "$work/hd-core.amd64.json"
says "Excepted in" "until 2000-06-15: the product does not use it" "Nothing in the images stops a release"
ends 0 "an exception lets it go on, on its last day too"

exception CVE-2000-0001 libexample1 2000-06-14
run "$work/hd-core.amd64.json"
says "the exception for CVE-2000-0001 in libexample1 ended on 2000-06-14" "fixed in 1.1"
ends 1 "an exception past its end stops"

for other in "CVE-2000-0009 libexample1" "CVE-2000-0001 libexample2"; do
  # shellcheck disable=SC2086 # two arguments
  exception $other 2000-12-31
  run "$work/hd-core.amd64.json"
  says "is not needed any more" "fixed in 1.1"
  ends 1 "an exception for another vulnerability or package does not cover it ($other)"
done

report hd-core.amd64
exception CVE-2000-0001 libexample1 2000-12-31
run "$work/hd-core.amd64.json"
says "the exception for CVE-2000-0001 in libexample1 is not needed any more"
ends 1 "an exception that matches nothing any more stops"

report hd-core.amd64 "$(finding CVE-2000-0001 libexample1 High not-fixed)"
run "$work/hd-core.amd64.json"
says "is not needed any more"
ends 1 "so does one for a vulnerability that would stop nothing"

# In a pull request.
report hd-core.amd64 "$fixed"
echo '[]' > "$EXCEPTIONS"
run --show "$work/hd-core.amd64.json"
says "fixed in 1.1" "they do not stop this work"
ends 0 "with --show it is said and stops nothing"

exception CVE-2000-0009 libexample1 2000-06-14
run --show "$work/hd-core.amd64.json"
says "ended on 2000-06-14" "they do not stop this work"
ends 0 "with --show an exception past its end neither"

report hd-core.amd64 "$(finding $'CVE-2000-0001\n::error::x' 'lib%1' High fixed 1.1)"
echo '[]' > "$EXCEPTIONS"
export GITHUB_ACTIONS=true
run --show "$work/hd-core.amd64.json"
unset GITHUB_ACTIONS
says "::warning title=The images would stop a release::high" "lib%251 1.0"
if [[ "$output" == *$'\n::error'* ]]; then problem "a name from the image starts a line"; fi
ends 0 "on GitHub an annotation has it, and names from the image stay within their line"

# An exceptions file that is not written as it should, also in a pull request.
report hd-core.amd64 "$fixed"
while IFS='~' read -r content what; do
  printf '%s' "$content" > "$EXCEPTIONS"
  run --show "$work/hd-core.amd64.json"
  says "$what"
  ends 1 "refused: $content"
done <<'CASES'
~not one list
[~cannot be read
{}~not one list
["CVE-2000-0001"]~not written between { and }
[{"vulnerability":"CVE-2000-0001","package":"a","until":"2000-12-31"}]~does not have vulnerability, package, until and reason
[{"vulnerability":"CVE-2000-0001","package":"a","until":"2000-12-31","reason":" "}]~a field that is empty
[{"vulnerability":"CVE-2000-0001","package":"a","until":"31/12/2000","reason":"b"}]~ends on 31/12/2000
[{"vulnerability":"CVE-2000-0001","package":"a","until":"2000-02-30","reason":"b"}]~ends on 2000-02-30
[{"vulnerability":"CVE-2000-0001","package":"a","until":"2000-12-31","reason":"b"},{"vulnerability":"CVE-2000-0001","package":"a","until":"2000-11-30","reason":"c"}]~is there 2 times
CASES
rm "$EXCEPTIONS"
run --show "$work/hd-core.amd64.json"
says "cannot be read"
ends 1 "refused: no exceptions file"

# A report that does not say what was scanned.
echo '[]' > "$EXCEPTIONS"
while IFS='~' read -r change what; do
  report hd-core.amd64
  jq "$change" "$work/hd-core.amd64.json" > "$work/changed.json"
  mv "$work/changed.json" "$work/hd-core.amd64.json"
  run --show "$work/hd-core.amd64.json"
  says "is not the report of an image"
  ends 1 "refused: a report with $what"
done <<'CASES'
empty~nothing in it
.matches = null~no list of vulnerabilities
.distro.name = ""~no system that the scanner knows
.descriptor.db.status.valid = false~a database that is not valid
CASES

report hd-core "$fixed"
run "$work/hd-core.json"
says "is not named <image>.<architecture>.json"
ends 1 "refused: a report whose name does not say the platform"

report hd-core.amd64
run --show "$work/hd-core.amd64.json" "$work/hd-core.arm64.json.missing/hd-core.arm64.json"
says "hd-core.arm64.json is not the report of an image"
ends 1 "refused: the report of one platform is missing"

run --show
ends 2 "no report is a mistake in the arguments"

# The file of this repository is written as it should.
report hd-core.amd64
EXCEPTIONS="$root/deploy/scan-exceptions.json" run --show "$work/hd-core.amd64.json"
ends 0 "deploy/scan-exceptions.json can be read"

# The scan, on images made for it.
bash "$root/scripts/vulnerable-image.sh" "$work/vulnerable.tar"
bash "$root/scripts/vulnerable-image.sh" "$work/one-platform.tar" linux/amd64
NO_PACKAGES=1 bash "$root/scripts/vulnerable-image.sh" "$work/unread.tar"

# start CASE ARGUMENT...: runs the scan beside the others.
start() {
  local name=$1
  shift
  {
    status=0
    bash "$root/scripts/scan-images.sh" "$@" > "$work/$name.output" 2>&1 || status=$?
    echo "$status" > "$work/$name.status"
  } &
}
# of CASE: its status and output.
of() {
  status=$(cat "$work/$1.status")
  output=$(cat "$work/$1.output")
}
start stopped "$work/vulnerable.tar"
start one-platform --show "$work/one-platform.tar"
start unread --show "$work/unread.tar"
start no-crates --show --crates "$work/vulnerable.tar"
GRYPE_DB_UPDATE_URL=http://127.0.0.1:9 start no-database --show "$work/vulnerable.tar"
EXCEPTIONS="$work/excepted.json"
exception GHSA-xvch-5gv4-984h minimist 2000-12-31
start excepted "$work/vulnerable.tar"
wait

script=scan-images.sh
run "$work/vulnerable.tar" "$work/elsewhere/vulnerable.tar"
says "vulnerable is given twice"
ends 1 "two images of one name are refused before anything starts"

# The scan with a container engine played here, which says what it is asked in $work/engine.
cat > "$work/engine.sh" <<'ENGINE'
#!/usr/bin/env bash
echo "$1 $2" >> "$PLAYED/engine"
case "$1" in
  ps) [ ! -e "$PLAYED/running" ] || echo container ;;
  rm) touch "$PLAYED/removed" ;;
  run) ;;
  *) exit 0 ;;
esac
for option in "$@"; do
  case "$option" in *:/out) out=${option%:/out} ;; esac
done
[ "$1" = run ] && [ -n "${out:-}" ] || exit 0
echo '{"components": [{"purl": "pkg:deb/debian/hd-test-package@1"}]}' > "$out/contents.json"
if [ -n "${INTERRUPTED:-}" ]; then
  echo "a scan runs" >> "$PLAYED/engine"
  touch "$PLAYED/running"
  for _ in $(seq 100); do [ -e "$PLAYED/removed" ] && break; sleep 0.1; done
  echo "a scan has ended" >> "$PLAYED/engine"
  exit 1
fi
[[ "$out" == *.arm64.out ]] || cp "$PLAYED/hd-core.amd64.json" "$out/report.json"
ENGINE
chmod +x "$work/engine.sh"
export PLAYED="$work" CONTAINER_ENGINE="$work/engine.sh"
run --show "$work/vulnerable.tar"
says "there is no report of $work/vulnerable.tar for linux/arm64" "not every image has been scanned"
ends 1 "a platform whose report is missing fails"

rm -f "$work/engine"
INTERRUPTED=1 bash "$root/scripts/scan-images.sh" "$work/vulnerable.tar" > /dev/null 2>&1 &
scanning=$!
for _ in $(seq 300); do
  [ "$(grep -c '^a scan runs' "$work/engine" 2> /dev/null || true)" != 2 ] || break
  sleep 0.1
done
kill "$scanning"
wait "$scanning" || true
[ "$(tail -n 1 "$work/engine")" = "volume rm" ] || problem "the last is not the volume's removal"
[ "$(grep -c '^a scan has ended' "$work/engine")" = 2 ] || problem "the volume goes while a scan runs"
output=$(cat "$work/engine")
status=0
ends 0 "interrupted, it ends its scans and then removes the volume"
unset CONTAINER_ENGINE

of stopped
says "critical " "GHSA-xvch-5gv4-984h" "minimist 0.0.8, fixed in" "in vulnerable (amd64, arm64)" \
  "These stop the release"
ends 1 "an image with a known vulnerability, for both platforms, stops the release"
of excepted
says "until 2000-12-31: the product does not use it" "Nothing in the images stops a release"
ends 0 "with an exception it goes on"
of unread
says "no package of the system was found in" "not every image has been scanned"
ends 1 "an image in which no package of the system is found fails"
of no-crates
says "no crate was found in the binary of $work/vulnerable.tar" "not every image has been scanned"
ends 1 "an image built here in whose binary no crate is found fails"
of stopped
says "with 1 packages of the system, 0 crates and 1 npm packages"
ends 1 "the scan says how many packages of each kind it has found"
of one-platform
says "for linux/arm64" "not every image can be read: nothing has been scanned"
ends 1 "an image without one of the platforms fails"
of no-database
says "the database of known vulnerabilities cannot be read: nothing has been scanned"
ends 1 "without its database the scan fails, also in a pull request"

summary
