#!/usr/bin/env bash
# Tests scripts/check-bills-of-materials.sh on the bills of materials that
# scripts/bills-of-materials.sh made of the images of this build, as they are and then with something
# missing, something that is not in the image, or something that is not SPDX.
#
# Usage:
#   bash scripts/test-bills-of-materials.sh VERSION DIRECTORY
#
# VERSION and DIRECTORY are those given to the script that made them. Needs what the check needs.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
version=${1:?usage: test-bills-of-materials.sh VERSION DIRECTORY}
made=$(cd "${2:?usage: test-bills-of-materials.sh VERSION DIRECTORY}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
# The first check downloads it, for all of them.
export SPDX_TOOLS=${SPDX_TOOLS:-$work/spdx-tools.jar}

# check STATUS: runs the check on $work/bills, which ends with STATUS, and keeps its output.
check() {
  local status=0
  output=$(bash "$root/scripts/check-bills-of-materials.sh" "$version" "$work/bills" 2>&1) || status=$?
  [ "$status" -eq "$1" ] || problem "status $status, not $1: $output"
}
# changed BILL FILTER: changes a bill of materials with a filter of jq.
changed() {
  jq "$2" "$made/$1.spdx.json" > "$work/bills/$1.spdx.json"
}
# says BILL TEXT: the check says TEXT of BILL.
says() {
  local of
  of=$(awk -v name="$1:" '/^(ok|FAILED) / { mine = $2 == name } mine' <<< "$output")
  [[ "$of" == *"$2"* ]] || problem "of $1 it does not say '$2': $of"
}
core=hd-core-$version assistant=hd-assistant-$version
zabbix=hd-zabbix-$version meshcentral=hd-meshcentral-$version

cp -r "$made" "$work/bills"
check 0
[ -f "$SPDX_TOOLS" ] || { echo "$output" >&2; exit 1; }
finish "the bills of materials of this build have what is in the images"

# of_kind KIND: the condition, for jq, that a package is of KIND: deb, cargo or npm.
of_kind() {
  echo "any(.externalRefs[]?; .referenceLocator | startswith(\"pkg:$1/\"))"
}
changed "$core-amd64" "del(.packages[] | select($(of_kind npm)))"
changed "$core-arm64" "(.packages[] | select(.name == \"scheduler\")) |= (.name = \"vitest\" | .versionInfo = \"$(
  jq -r '.packages["node_modules/vitest"].version' "$root/web/package-lock.json")\")"
changed "$assistant-amd64" "del(.packages[] | select($(of_kind cargo)))"
changed "$assistant-arm64" "del(.packages[] | select($(of_kind deb)))"
changed "$zabbix-amd64" '(.packages[] | select(.name == "tokio")).versionInfo = "0.0.1"'
changed "$zabbix-arm64" '(.packages[] | select(.name == "libc6").externalRefs[].referenceLocator) |= sub("arch=arm64"; "arch=amd64")'
changed "$meshcentral-amd64" 'del(.packages[3].downloadLocation)'
changed "$meshcentral-arm64" '(.packages[] | select(.name == "tokio")).name = "rcgen"'
check 1
says "$core-amd64" "the npm package react 1"
says "$core-amd64" "is not in it"
finish "one without the UI's npm packages fails"
says "$core-arm64" "the npm package vitest "
says "$core-arm64" "is in it, which the UI does not ship"
finish "one with an npm package that only tests the UI fails"
says "$assistant-amd64" "the crate hd-assistant is not in it"
says "$assistant-amd64" "the crate tokio is not in it"
finish "one without the crates fails"
says "$assistant-arm64" "libc6 is not in it"
finish "one without the system's packages fails"
says "$zabbix-amd64" "the crate tokio 0.0.1 is not in Cargo.lock"
finish "one with a crate at another version fails"
says "$zabbix-arm64" "libc6 is not for arm64"
finish "one of the other platform fails"
says "$meshcentral-amd64" "it is not valid SPDX"
says "$meshcentral-amd64" "downloadLocation"
finish "one that is not valid SPDX fails"
says "$meshcentral-arm64" "the crate rcgen is in it, which only the tests use"
finish "one with a crate that only the tests use fails"

rm -r "$work/bills"
cp -r "$made" "$work/bills"
rm "$work/bills/$core-arm64.spdx.json"
echo '{}' > "$work/bills/$zabbix-amd64.spdx.json"
cp "$made/$core-amd64.spdx.json" "$work/bills/$assistant-amd64.spdx.json"
touch "$work/bills/hd-other-$version-amd64.spdx.json"
check 1
[[ "$output" == *"there is no $work/bills/$core-arm64.spdx.json"* ]] || problem "$output"
finish "one that is missing fails"
[[ "$output" == *"hd-other-$version-amd64.spdx.json is none of them"* ]] || problem "$output"
finish "a file that is of no image fails"
says "$assistant-amd64" "it is called $core-amd64"
says "$assistant-amd64" "the image has no UI"
finish "one of another image fails"
says "$zabbix-amd64" "it has no package of the system"
finish "one that is empty fails"

summary
