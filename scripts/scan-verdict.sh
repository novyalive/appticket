#!/usr/bin/env bash
# Says what the scan of the images means for a release, from the scanner's reports
# (scripts/scan-images.sh, which makes them and runs this):
#
# - a vulnerability of high or critical severity that has a fix stops it;
# - one without a fix, or of a lower severity, is listed and does not;
# - one with a fix and no severity yet ("Unknown") does not either, and is shown apart, for a person to
#   look at;
# - an exception lets one go on until its end, that day included. An exception past its end, or that
#   no vulnerability that would stop the release needs any more, stops it too, so that the file says
#   what is true.
#
# The exceptions are in deploy/scan-exceptions.json, a list of
#   { "vulnerability": "CVE-2000-0001", "package": "libexample1", "until": "2000-01-31",
#     "reason": "why the release can go out with it" }
# each for one vulnerability, by the identifier this prints, in one package, in every image.
# docs/development.md (Vulnerabilities in the images) says when to write one.
#
# Usage:
#   bash scripts/scan-verdict.sh [--show] REPORT...
#
# REPORT is a report of Grype in JSON, in a file named <image>.<architecture>.json. --show says the
# same and stops nothing, for a pull request; an exceptions file that is not written as it should or
# a report that does not say what was scanned, or with a severity that is not one of the scanner's, fails
# with it too.
#
# Environment: EXCEPTIONS (deploy/scan-exceptions.json) and TODAY (the day in UTC, 2000-01-31), for
# the tests. Needs jq. On GitHub it adds an annotation, which a pull request shows. It exits with 1
# when something stops the release, and with 2 for a mistake in the arguments.
# scripts/test-scan-images.sh tests it.
set -euo pipefail

show=
if [ "${1:-}" = --show ]; then
  show=1
  shift
fi
if [ $# -eq 0 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 [--show] REPORT..." >&2
  exit 2
fi
exceptions=${EXCEPTIONS:-$(cd "$(dirname "$0")/.." && pwd)/deploy/scan-exceptions.json}
today=${TODAY:-$(date -u +%F)}

refuse() {
  echo "scan-verdict: $*" >&2
  exit 1
}

# What is wrong in the exceptions file, a line each.
# shellcheck disable=SC2016 # jq's own variables
mistakes=$(jq -rs '
  def a_day: . as $day
    | try (strptime("%Y-%m-%d") | mktime | strftime("%Y-%m-%d") == $day) catch false;
  if length != 1 or (.[0] | type) != "array" then "it is not one list, between [ and ]" else
    .[0]
    | (to_entries[] | "exception \(.key + 1)" as $which | .value
        | if type != "object" then "\($which) is not written between { and }"
          elif keys != ["package", "reason", "until", "vulnerability"]
          then "\($which) does not have vulnerability, package, until and reason, and nothing else"
          elif any(.[]; type != "string" or test("^\\s*$"))
          then "\($which) has a field that is empty or not a text"
          elif (.until | a_day | not) then "\($which) ends on \(.until): write a day as 2000-01-31"
          else empty end),
      (map(objects | [.vulnerability, .package]) | group_by(.)[] | select(length > 1)
        | "\(.[0][0]) in \(.[0][1]) is there \(length) times")
  end' "$exceptions") || refuse "$exceptions cannot be read"
[ -z "$mistakes" ] || refuse "$exceptions: $mistakes"

for report in "$@"; do
  # The verdict takes the image and the platform from there.
  [[ "${report##*/}" =~ ^.+\.(amd64|arm64)\.json$ ]] \
    || refuse "$report is not named <image>.<architecture>.json"
  # An image in which the scanner finds no system it knows would have no vulnerability either.
  jq -es 'length == 1 and (.[0] | (.matches | type) == "array" and .descriptor.db.status.valid == true
    and ((.distro.name // "") != ""))' "$report" > /dev/null \
    || refuse "$report is not the report of an image whose system the scanner knows"
  # A word that is not known here could be a high severity written in another way.
  unknown=$(jq -r '[.matches[].vulnerability.severity
    | select(IN("Critical", "High", "Medium", "Low", "Negligible", "Unknown") | not) | tojson]
    | unique | join(", ")' "$report")
  [ -z "$unknown" ] || refuse "$report has a severity that is not one of the scanner's: $unknown"
done

# shellcheck disable=SC2016 # jq's own variables
verdict=$(jq -n --slurpfile exceptions "$exceptions" --arg today "$today" '
  # Names and versions come from the images: they stay on their line.
  def clean: tostring | gsub("[[:cntrl:]]"; " ");
  def pad($width): . + (" " * ($width - length));
  def rank: {Critical: 0, High: 1, Medium: 2, Low: 3, Negligible: 4, Unknown: 5}[.];
  def where: group_by(.image)
    | map("\(.[0].image) (\(map(.architecture) | unique | join(", ")))") | join(", ");
  def line: "\(.severity | ascii_downcase | pad(10)) \(.id | pad(20)) \(.package) \(.version), "
    + (if .fix then "fixed in \(.fix)" else "no fix" end) + ", in \(.where)";

  $exceptions[0] as $exceptions
  | [inputs
      | (input_filename | sub("^.*/"; "") | capture("^(?<image>.+)\\.(?<architecture>[^.]+)\\.json$"))
        as $scanned
      | .matches[]
      | $scanned + {
          id: (.vulnerability.id | clean),
          severity: .vulnerability.severity,
          package: (.artifact.name | clean),
          version: (.artifact.version | clean),
          fix: (if .vulnerability.fix.state == "fixed"
            then .vulnerability.fix.versions // [] | join(" or ") | clean
              | if . == "" then "a later version" else . end
            else null end)
        }]
  | group_by([.id, .package, .version, .severity, .fix])
  | map(.[0] + {where: where})
  | sort_by([(.severity | rank), .package, .id])
  | map(. as $finding
      | .stops = (.fix != null and (.severity | rank) < 2)
      | .exception = first(($exceptions[]
          | select(.vulnerability == $finding.id and .package == $finding.package)), null))
  | . as $findings
  | {
      listed: map(select((.stops or (.fix != null and .severity == "Unknown")) | not) | line),
      unrated: map(select(.fix != null and .severity == "Unknown") | line),
      excepted: map(select(.stops and .exception and .exception.until >= $today)
        | "\(line), until \(.exception.until): \(.exception.reason | clean)"),
      stopping: map(select(.stops and (.exception == null or .exception.until < $today)) | line),
      stale: [$exceptions[]
        | . as $exception
        | "the exception for \(.vulnerability | clean) in \(.package | clean)" as $which
        | if .until < $today then "\($which) ended on \(.until)"
          elif any($findings[]; .stops and .id == $exception.vulnerability
            and .package == $exception.package) | not
          then "\($which) is not needed any more: nothing that would stop the release matches it"
          else empty end]
    }' "$@")

# section KEY TITLE: what the verdict has under KEY, when there is any.
section() {
  local lines
  lines=$(jq -r --arg key "$1" '.[$key][] | "  " + .' <<< "$verdict")
  [ -n "$lines" ] || return 0
  printf '%s:\n%s\n\n' "$2" "$lines"
}

section listed "Listed only, without a fix or below high"
section excepted "Excepted in $exceptions"
section unrated "With a fix and without a severity yet: look at them, they stop nothing"
section stopping "High or critical with a fix: update these packages"
section stale "Exceptions to remove or to look at again"

# annotate LEVEL KEYS TITLE: what the verdict has under KEYS, as an annotation of the run on GitHub.
annotate() {
  [ -n "${GITHUB_ACTIONS:-}" ] || return 0
  # It is one line, in which %0A is a new one.
  echo "::$1 title=$3::$(jq -r "$2"' | map(gsub("%"; "%25")) | join("%0A")' <<< "$verdict")"
}

if jq -e '.unrated != []' <<< "$verdict" > /dev/null; then
  annotate warning .unrated "A fix without a severity yet, to look at"
fi
if jq -e '.stopping + .stale == []' <<< "$verdict" > /dev/null; then
  echo "Nothing in the images stops a release."
  exit 0
fi
if [ -n "$show" ]; then
  annotate warning '.stopping + .stale' "The images would stop a release"
  echo "These would stop a release; they do not stop this work."
  exit 0
fi
annotate error '.stopping + .stale' "The images stop the release"
echo "These stop the release: docs/development.md (Vulnerabilities in the images) says what to do." >&2
exit 1
