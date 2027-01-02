#!/usr/bin/env bash
# Checks the bills of materials of the four images (scripts/bills-of-materials.sh): that there is one
# for each platform of each, that it is valid SPDX, by the tool of who writes the standard, and that it
# has what is in the image and nothing else:
# - a package of the system that every image has (libc6), for its platform;
# - the product's own crate and one that each program is built on (tokio), each crate at a version
#   of Cargo.lock, and none that only the tests use (rcgen);
# - in the core's, each npm package that the UI depends on (`dependencies` of web/package.json), at
#   the version of its lock file, and none that only builds or tests it; in the others' none.
#
# Usage:
#   bash scripts/check-bills-of-materials.sh VERSION DIRECTORY
#
# Environment: SPDX_TOOLS, where the jar of spdx/tools-java is, at the version and the checksum below. It is
# downloaded there when it is not there yet, and into a folder of its own without SPDX_TOOLS. Needs bash,
# jq and java, and curl for the download, which GitHub's runners have. It prints a line per file and exits
# with 1 when something is not as it should.
# scripts/test-bills-of-materials.sh tests it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"

# docs/development.md (Updates) says how to change it.
spdx_tools_url=https://repo1.maven.org/maven2/org/spdx/tools-java/2.0.7/tools-java-2.0.7-jar-with-dependencies.jar
spdx_tools_sha256=bf99a8b2ffbea238c1451c6b4be568870f18b4aac93d0dbff755f2b0b7ce43f3

if [ $# -ne 2 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 VERSION DIRECTORY" >&2
  exit 2
fi
version=$1
directory=$2

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tools=${SPDX_TOOLS:-$work/spdx-tools.jar}
# The site refuses whoever asks too often, for a while: a minute of tries, each after twice as long.
[ -f "$tools" ] || curl -sSfL --retry 6 -o "$tools" "$spdx_tools_url"
sha256sum --check --quiet <<< "$spdx_tools_sha256  $tools"

# The crates of Cargo.lock, a name and a version a line.
tr -d '\r' < "$root/Cargo.lock" \
  | awk -F '"' '/^name = / { name = $2 } /^version = / && name { print name, $2; name = "" }' > "$work/crates"

expected=()
for image in "${images[@]}"; do
  for architecture in "${architectures[@]}"; do
    name=$image-$version-$architecture
    bill=$directory/$name.spdx.json
    expected+=("$name.spdx.json")
    if [ ! -f "$bill" ]; then
      problem "there is no $bill"
      finish "$name"
      continue
    fi
    # Its own copy of the list of licences, so that it asks nobody.
    if ! verdict=$(java -Dorg.spdx.useJARLicenseInfoOnly=true -jar "$tools" Verify "$bill" 2>&1); then
      problem "it is not valid SPDX: $(cut -c 1-300 <<< "$verdict" | sed -n '1,5p')"
    fi
    problems+=$(jq -r --arg name "$name" --arg image "$image" --arg architecture "$architecture" \
      --rawfile crates "$work/crates" --slurpfile manifest "$root/web/package.json" \
      --slurpfile lock "$root/web/package-lock.json" '
      # The packages of a kind, by what their address (purl) starts with.
      def of_kind($kind): [.packages[]? | . as $package
        | (.externalRefs[]? | select(.referenceType == "purl") | .referenceLocator
            | select(startswith("pkg:\($kind)/"))) as $purl
        | {name, version: .versionInfo, $purl}];
      def has($name): any(.[]; .name == $name and (.version // "" | test("[0-9]")));
      $lock[0].packages as $locked
      | ($crates | split("\n")) as $crates
      | of_kind("deb") as $system | of_kind("cargo") as $rust | of_kind("npm") as $npm
      | if .name != $name then "it is called \(.name)" else empty end,
        if .spdxVersion != "SPDX-2.3" then "it is in \(.spdxVersion), not SPDX-2.3" else empty end,
        if $system | has("libc6") | not then "it has no package of the system: libc6 is not in it" else empty end,
        # The start of a program linked for the other platform is of a package that does not say one.
        ($system[] | select(.purl | test("[?&]arch=") and (test("[?&]arch=(all|\($architecture))(&|$)") | not))
          | "\(.name) is not for \($architecture)"),
        (($image, "tokio") as $crate | select($rust | has($crate) | not) | "the crate \($crate) is not in it"),
        ($rust[] | select("\(.name) \(.version)" | IN($crates[]) | not)
          | "the crate \(.name) \(.version) is not in Cargo.lock"),
        (if $rust | any(.name == "rcgen") then "the crate rcgen is in it, which only the tests use" else empty end),
        if $image == "hd-core" then
          ($manifest[0].dependencies | keys[] as $package
            | $locked["node_modules/\($package)"].version as $at
            | select(any($npm[]; .name == $package and .version == $at) | not)
            | "the npm package \($package) \($at) is not in it"),
          ($npm[] | . as $package
            | select(any($locked | to_entries[];
                (.key | endswith("node_modules/\($package.name)")) and .value.version == $package.version
                and (.value.dev // false | not)) | not)
            | "the npm package \(.name) \(.version) is in it, which the UI does not ship")
        else ($npm[] | "the npm package \(.name) is in it, and the image has no UI")
        end
      | "    \(.)"' "$bill" 2>&1 || echo "    it cannot be read")
    [ -z "$problems" ] || problems+=$'\n'
    finish "$name: $(jq -r '[.packages[]?.externalRefs[]?.referenceLocator // "" | capture("^pkg:(?<kind>deb|cargo|npm)/").kind]
      | group_by(.) | map("\(length) \(.[0])") | join(", ")' "$bill" 2> /dev/null || true)"
  done
done
for bill in "$directory"/*; do
  [[ " ${expected[*]} " == *" ${bill##*/} "* ]] || problem "$bill is none of them"
done
finish "no other file"

summary
