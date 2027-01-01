#!/usr/bin/env bash
# Makes the bills of materials of the four images, one for each platform, in SPDX 2.3: what is in
# the image, by name and version: the system's packages as Debian's own list has them, the crates
# compiled into the binary, which cargo-auditable wrote into it, and the npm packages in the UI's
# bundle, which its build listed (deploy/Dockerfile). None of the three is guessed from the image's
# files. .github/workflows/images.yml runs it on the images it has built, for a release and on every
# pull request, and then scripts/check-bills-of-materials.sh.
#
# Usage:
#   bash scripts/bills-of-materials.sh VERSION DIRECTORY REGISTRY OUTDIR
#
# DIRECTORY has <image>.tar for each image, in the OCI format; REGISTRY is where a release publishes
# them, such as ghcr.io/novyalive, by which each bill of materials names its image. OUTDIR gets a file for each platform
# of each, hd-core-VERSION-amd64.spdx.json and so on, which names the image's digest for that
# platform: its content is what the digest is of.
#
# The tool is Syft, of the same makers as the scanner (scripts/scan-images.sh) and fixed to a digest
# as it is: docs/development.md (Updates) says how to change it. It has no network, no credentials and
# nothing of this machine but the image, which it reads without running it.
#
# Environment: CONTAINER_ENGINE (docker; podman). Needs the container engine, skopeo and jq, which
# GitHub's runners have. scripts/test-bills-of-materials.sh tests what it makes.
set -euo pipefail

syft_image=docker.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03

if [ $# -ne 4 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 VERSION DIRECTORY REGISTRY OUTDIR" >&2
  exit 2
fi
version=$1
directory=$2
registry=$3
out=$4
engine=${CONTAINER_ENGINE:-docker}
# shellcheck source=scripts/images.sh
source "$(dirname "$0")/images.sh"

fail() {
  echo "bills-of-materials: $*" >&2
  exit 1
}
for tool in "$engine" skopeo jq; do
  command -v "$tool" > /dev/null || fail "$tool is needed"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The tool has no right to read what its user may not.
chmod 755 "$work"
mkdir -p "$out"

for image in "${images[@]}"; do
  archive=$directory/$image.tar
  for architecture in "${architectures[@]}"; do
    name=$image-$version-$architecture
    # The digest of the image for this platform, which its bill of materials says it is of.
    digest=$(skopeo inspect --raw "oci-archive:$archive" | jq -er --arg architecture "$architecture" \
      '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == $architecture)]
        | if length == 1 then .[0].digest else empty end') \
      || fail "$archive cannot be read, or is not for linux/$architecture"
    mkdir "$work/$name"
    mkdir -m 777 "$work/$name.out"
    skopeo copy --quiet --preserve-digests --override-os linux --override-arch "$architecture" \
      "oci-archive:$archive" "oci:$work/$name:$version" || fail "$archive cannot be read for linux/$architecture"
    "$engine" run --rm --network none "${sandbox[@]}" -e SYFT_CHECK_FOR_APP_UPDATE=false \
      -e SYFT_FILE_METADATA_SELECTION=none -v "$work/$name:/image:ro" -v "$work/$name.out:/out" \
      "$syft_image" scan oci-dir:/image --quiet --source-name "$registry/$image" \
      --source-version "$version" --output spdx-json=/out/bill.json \
      || fail "there is no bill of materials of $archive for linux/$architecture"
    # What Syft writes is made valid SPDX, and a bill of packages:
    # - the files go, which it names without their checksum and as part of packages that it says it
    #   has not looked into;
    # - the licences that Debian's packages write in capitals here and not there are one, since SPDX
    #   reads two references that differ by that alone as the same one twice.
    jq --arg name "$name" --arg digest "${digest#sha256:}" '
      ([.files[]?.SPDXID | {(.): true}] | add // {}) as $files
      | (.hasExtractedLicensingInfos // [] | group_by(.licenseId | ascii_downcase)) as $licences
      | ([$licences[] | .[0].licenseId as $kept | .[1:][] | {(.licenseId): $kept}] | add // {}) as $renamed
      | def one_reference: gsub("(?<id>LicenseRef-[A-Za-z0-9.-]+)"; $renamed[.id] // .id);
      if any(.packages[]; .primaryPackagePurpose == "CONTAINER" and .checksums[0].checksumValue == $digest) | not
      then error("it is not of the image sha256:\($digest)") else . end
      | .name = $name
      | .hasExtractedLicensingInfos = ($licences | map(.[0]))
      | del(.files)
      | .relationships |= map(select(($files[.spdxElementId] or $files[.relatedSpdxElement]) | not))
      | .packages |= map(.filesAnalyzed = false | del(.packageVerificationCode)
          | .licenseDeclared |= one_reference | .licenseConcluded |= one_reference)
      ' "$work/$name.out/bill.json" > "$work/$name.spdx.json" \
      || fail "the bill of materials of $archive for linux/$architecture is not as expected"
    mv "$work/$name.spdx.json" "$out/$name.spdx.json"
    rm -rf "${work:?}/$name"
    echo "bills-of-materials: $out/$name.spdx.json, $(jq '.packages | length' "$out/$name.spdx.json") packages," \
      "of $registry/$image@$digest"
  done
done
