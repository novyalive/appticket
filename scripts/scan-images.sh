#!/usr/bin/env bash
# Scans images for known vulnerabilities, each for amd64 and for arm64, and says what stops a
# release (scripts/scan-verdict.sh, which has the rules). The release runs it on the images it has
# built and not published yet (.github/workflows/images.yml, which CI runs on every pull request
# too), and every week it runs on those of the latest release (scripts/scan-release.sh).
#
# Usage:
#   bash scripts/scan-images.sh [--show] [--plain-http] IMAGE...
#
# IMAGE is an archive in the OCI format, <image>.tar, or an image in a registry,
# ghcr.io/novyalive/hd-core:1.2.3. --show stops nothing; --plain-http reads a test registry over
# HTTP. Either way it fails when it has not looked: an image that cannot be read or lacks a platform,
# a vulnerability database that cannot be downloaded, or one that is older than five days.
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
engine=${CONTAINER_ENGINE:-docker}
show=()
plain_http=()
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --show) show=(--show) ;;
    --plain-http) plain_http=(--src-tls-verify=false) ;;
    *) break ;;
  esac
  shift
done
if [ $# -eq 0 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 [--show] [--plain-http] IMAGE..." >&2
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
clean_up() {
  "$engine" volume rm -f "$database" > /dev/null 2>&1 || true
  rm -rf "$work"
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
  "$engine" run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -v "$database:/database" -e GRYPE_DB_CACHE_DIR=/database -e GRYPE_CHECK_FOR_APP_UPDATE=false \
    "${options[@]}" "$scanner_image" "$@"
}

echo "The database of known vulnerabilities:"
"$engine" volume create "$database" > /dev/null
scanner ${GRYPE_DB_UPDATE_URL:+-e "GRYPE_DB_UPDATE_URL=$GRYPE_DB_UPDATE_URL"} -- db update \
  || fail "the database of known vulnerabilities cannot be read: nothing has been scanned"

reports=()
for image in "$@"; do
  case "$image" in
    *.tar) name=$(basename "$image" .tar); source=oci-archive:$image ;;
    *) name=${image##*/}; name=${name%%[:@]*}; source=docker://$image ;;
  esac
  for architecture in amd64 arm64; do
    copy=$work/$name.$architecture
    report=$work/reports/$name.$architecture.json
    [ ! -e "$report" ] || fail "$name is given twice"
    # Only this platform of the image, which the scanner then cannot take for another.
    skopeo copy --quiet --override-os linux --override-arch "$architecture" "${plain_http[@]}" \
      "$source" "oci:$copy:scanned" || fail "$image cannot be read for linux/$architecture"
    scanner --network none -v "$copy:/image:ro" -e GRYPE_DB_AUTO_UPDATE=false \
      -- --quiet --output json oci-dir:/image > "$report" \
      || fail "$image has not been scanned for linux/$architecture"
    found=$(jq -r '.source.target.architecture' "$report")
    [ "$found" = "$architecture" ] || fail "$image for linux/$architecture is for $found"
    rm -rf "$copy"
    echo "scanned $image for linux/$architecture"
    reports+=("$report")
  done
done
echo

bash "$here/scan-verdict.sh" "${show[@]}" "${reports[@]}"
