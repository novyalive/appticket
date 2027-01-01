#!/usr/bin/env bash
# Tests what stops a release for known vulnerabilities: the rules (scripts/scan-verdict.sh) on
# reports written here, with invented vulnerabilities, and then the scan itself
# (scripts/scan-images.sh) on images made here, from nothing and never run. They hold the
# package.json of minimist 0.0.8, whose vulnerability GHSA-xvch-5gv4-984h, critical and fixed in
# 0.2.4, has been known since 2022: only the scanner's database comes from outside.
#
# Usage:
#   bash scripts/test-scan-images.sh [--rules]
#
# --rules tests the rules only. Needs jq and, for the scan, docker with a builder that writes the OCI
# format for two platforms (docker/setup-buildx-action), skopeo and the network.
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
  "$(finding CVE-2000-0007 libd Medium fixed 1.1)" "$(finding CVE-2000-0008 libe Unknown fixed 1.1)"
run "$work/hd-core.amd64.json"
says "liba 1.0, no fix" "libb 1.0, no fix" "libc 1.0, no fix" "libd 1.0, fixed in 1.1" \
  "libe 1.0, fixed in 1.1" "Nothing in the images stops a release"
ends 0 "those without a fix or below high are listed and stop nothing"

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

run --show
ends 2 "no report is a mistake in the arguments"

# The file of this repository is written as it should.
report hd-core.amd64
EXCEPTIONS="$root/deploy/scan-exceptions.json" run --show "$work/hd-core.amd64.json"
ends 0 "deploy/scan-exceptions.json can be read"

if [ "${1:-}" = --rules ]; then summary; exit 0; fi

# The scan, on images made for it.
mkdir -p "$work/image/usr/lib/node_modules/minimist"
printf 'ID=debian\nVERSION_ID="13"\nNAME="Debian GNU/Linux"\n' > "$work/image/os-release"
printf '{"name": "minimist", "version": "0.0.8"}\n' > "$work/image/usr/lib/node_modules/minimist/package.json"
printf 'FROM scratch\nCOPY os-release /etc/os-release\nCOPY usr /usr\n' > "$work/image/Dockerfile"
# image NAME PLATFORMS: the image as an archive, $work/NAME.tar, as the release builds its own.
image() {
  docker buildx build --quiet --platform "$2" --output "type=oci,dest=$work/$1.tar" "$work/image" > /dev/null
}
image vulnerable linux/amd64,linux/arm64
script=scan-images.sh

run "$work/vulnerable.tar"
says "critical " "GHSA-xvch-5gv4-984h" "minimist 0.0.8, fixed in" "in vulnerable (amd64, arm64)" \
  "These stop the release"
ends 1 "an image with a known vulnerability, for both platforms, stops the release"

exception GHSA-xvch-5gv4-984h minimist 2000-12-31
run "$work/vulnerable.tar"
says "until 2000-12-31: the product does not use it" "Nothing in the images stops a release"
ends 0 "with an exception it goes on"

image one-platform linux/amd64
run --show "$work/one-platform.tar"
says "arm64"
ends 1 "an image without one of the platforms fails"

GRYPE_DB_UPDATE_URL=http://127.0.0.1:9 run --show "$work/vulnerable.tar"
says "the database of known vulnerabilities cannot be read: nothing has been scanned"
ends 1 "without its database the scan fails, also in a pull request"

summary
