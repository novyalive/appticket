#!/usr/bin/env bash
# Scans images for known vulnerabilities, each for amd64 and for arm64, and says what stops a
# release (scripts/scan-verdict.sh, which has the rules). The release runs it on the images it has
# built and not published yet (.github/workflows/images.yml, which CI runs on every pull request
# too), and every week it runs on those of the latest release (scripts/scan-release.sh).
#
# Usage:
#   bash scripts/scan-images.sh [--show] [--crates] [--plain-http] IMAGE...
#
# IMAGE is an archive in the OCI format, <image>.tar, or an image in a registry,
# ghcr.io/novyalive/hd-core:1.2.3. --show stops nothing; --plain-http reads a test registry over
# HTTP. Either way it fails when it has not looked: an image that cannot be read or lacks a platform,
# a vulnerability database that cannot be downloaded, or one that is older than five days, or an image in
# which the scanner finds no package of the system. --crates makes it fail, too, when it finds no crate
# in an image: those built here carry the list of theirs in their binary (deploy/Dockerfile), and those
# of the releases up to 0.14.0, which the weekly scan may look at, do not.
#
# The scanner is Grype, from its image fixed to a digest: docs/development.md (Updates) says how to
# change it. Only the download of its database has the network. The scan itself has none, no
# credentials and nothing of this machine but the image, and reads each image as it is, without
# running it.
#
# Environment: EXCEPTIONS and TODAY (scripts/scan-verdict.sh), CONTAINER_ENGINE (docker; podman),
# GRYPE_DB_UPDATE_URL (where the database is, the scanner's own address; the tests give a wrong one).
# Needs the container engine, skopeo and jq, which GitHub's runners have. It exits with 1 when a
# release would stop or the scan fails, and with 2 for a mistake in the arguments.
# scripts/test-scan-images.sh tests it.
set -euo pipefail

scanner_image=docker.io/anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=scripts/images.sh
source "$here/images.sh"
engine=${CONTAINER_ENGINE:-docker}
show=()
crates_needed=
plain_http=()
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --show) show=(--show) ;;
    --crates) crates_needed=1 ;;
    --plain-http) plain_http=(--src-tls-verify=false) ;;
    *) break ;;
  esac
  shift
done
if [ $# -eq 0 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 [--show] [--crates] [--plain-http] IMAGE..." >&2
  exit 2
fi

fail() {
  echo "scan-images: $*" >&2
  exit 1
}

for tool in "$engine" skopeo jq; do
  command -v "$tool" > /dev/null || fail "$tool is needed"
done

work=$(mktemp -d)
# Of its own, so that two scans at once do not share it, and removed at the end.
database=hd-scan-$$-$RANDOM
# Also when it is interrupted: what runs beside it ends before its files and the volume go.
clean_up() {
  local containers
  containers=$("$engine" ps --all --quiet --filter "label=hd-scan=$database") || containers=
  # shellcheck disable=SC2086 # an identifier each
  [ -z "$containers" ] || "$engine" rm -f $containers > /dev/null || true
  wait || true
  "$engine" volume rm -f "$database" > /dev/null \
    || echo "scan-images: the volume $database is still there: remove it by hand" >&2
  rm -rf "$work" || true
}
trap clean_up EXIT
# The scanner has no capability, not even that of reading what its user may not.
chmod 755 "$work"
mkdir "$work/reports"

# scanner OPTION... -- ARGUMENT...: runs the scanner in its container, with the engine's OPTIONs.
scanner() {
  local options=()
  while [ "$1" != -- ]; do options+=("$1"); shift; done
  shift
  "$engine" run --rm --label "hd-scan=$database" "${sandbox[@]}" \
    -e GRYPE_DB_CACHE_DIR=/database -e GRYPE_CHECK_FOR_APP_UPDATE=false "${options[@]}" "$scanner_image" "$@"
}

# Each platform of each image, as <image>.<architecture>: what it is a part of, and where it is.
platforms=()
declare -A image_of source_of
for image in "$@"; do
  case "$image" in
    *.tar) name=$(basename "$image" .tar); source=oci-archive:$image ;;
    *) name=${image##*/}; name=${name%%[:@]*}; source=docker://$image ;;
  esac
  for architecture in "${architectures[@]}"; do
    platform=$name.$architecture
    [ -z "${image_of[$platform]:-}" ] || fail "$name is given twice"
    platforms+=("$platform")
    image_of[$platform]=$image
    source_of[$platform]=$source
  done
done

# each_platform COMMAND: runs COMMAND on every platform, four at a time, as many as the processors of
# GitHub's runners, and fails when one fails.
each_platform() {
  local platform running=0 failed=
  for platform in "${platforms[@]}"; do
    if [ "$running" -eq 4 ]; then
      wait -n || failed=1
      running=$((running - 1))
    fi
    "$1" "$platform" &
    running=$((running + 1))
  done
  while [ "$running" -gt 0 ]; do
    wait -n || failed=1
    running=$((running - 1))
  done
  [ -z "$failed" ]
}

# fetch PLATFORM: copies that platform alone, which the scanner then cannot take for another.
fetch() {
  local architecture=${1##*.} found
  skopeo copy --quiet --override-os linux --override-arch "$architecture" "${plain_http[@]}" \
    "${source_of[$1]}" "oci:$work/$1:scanned" \
    || fail "${image_of[$1]} cannot be read for linux/$architecture"
  # An image for one platform only is copied whatever it is for.
  found=$(skopeo inspect --config "oci:$work/$1:scanned" | jq -r .architecture)
  [ "$found" = "$architecture" ] || fail "${image_of[$1]} is for $found, and not for linux/$architecture"
}

# scan PLATFORM: writes its report. What fails in it is to be looked at command by command: bash does
# not stop by itself at an error in what runs before an ||, as each_platform does below.
scan() {
  local packages crates npm
  # Written by the scanner's user, which has no right on a directory of ours.
  mkdir -m 777 "$work/$1.out" || fail "$work cannot be written"
  scanner --network none -v "$database:/database:ro" -v "$work/$1:/image:ro" -v "$work/$1.out:/out" \
    -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_DB_VALIDATE_BY_HASH_ON_START=false \
    -- --quiet --output json=/out/report.json --output cyclonedx-json=/out/contents.json oci-dir:/image \
    || fail "${image_of[$1]} has not been scanned for linux/${1##*.}"
  # A scanner that does not find what is installed finds no vulnerability either.
  read -r packages crates npm < <(jq -r '[.components[]?.purl // ""] as $purls
    | ["deb", "cargo", "npm"] | map("pkg:\(.)/" as $kind | $purls | map(select(startswith($kind))) | length)
    | join(" ")' "$work/$1.out/contents.json") \
    || fail "the scanner does not say what is in ${image_of[$1]}"
  [ "$packages" -gt 0 ] || fail "no package of the system was found in ${image_of[$1]} for linux/${1##*.}"
  [ -z "$crates_needed" ] || [ "$crates" -gt 0 ] \
    || fail "no crate was found in the binary of ${image_of[$1]} for linux/${1##*.}"
  cp "$work/$1.out/report.json" "$work/reports/$1.json" \
    || fail "there is no report of ${image_of[$1]} for linux/${1##*.}"
  echo "scanned ${image_of[$1]} for linux/${1##*.}, with $packages packages of the system, $crates crates and $npm npm packages"
}

each_platform fetch || fail "not every image can be read: nothing has been scanned"

echo "The database of known vulnerabilities:"
"$engine" volume create "$database" > /dev/null
# Its whole content is checked here, once: the scans read it from a volume that they cannot write.
{ scanner -v "$database:/database" ${GRYPE_DB_UPDATE_URL:+-e "GRYPE_DB_UPDATE_URL=$GRYPE_DB_UPDATE_URL"} \
    -- db update && scanner --network none -v "$database:/database:ro" -- db status; } \
  || fail "the database of known vulnerabilities cannot be read: nothing has been scanned"

each_platform scan || fail "not every image has been scanned"
echo

# Each platform by its name, so that a report that is not there is refused.
reports=()
for platform in "${platforms[@]}"; do reports+=("$work/reports/$platform.json"); done
bash "$here/scan-verdict.sh" "${show[@]}" "${reports[@]}"
