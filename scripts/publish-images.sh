#!/usr/bin/env bash
# Publishes the four images to a registry, each for amd64 and arm64, under a release's version. It
# builds nothing: it copies the archives that were built and scanned before
# (.github/workflows/images.yml), so that what is published is what was scanned, and checks that the
# registry has them with the same digest. With --latest it moves `latest` to those same images, by
# their digests, which a release does once the signatures of everything it has published are verified; a
# pre-release (1.2.3-rc.1) moves nothing. The release workflow runs it (.github/workflows/release.yml) and CI runs
# it against a throwaway registry (scripts/test-publish-images.sh).
#
# Usage:
#   bash scripts/publish-images.sh [--plain-http] VERSION DIRECTORY REGISTRY
#   bash scripts/publish-images.sh --latest [--plain-http] VERSION DIGESTS REGISTRY
#
# DIRECTORY has <image>.tar for each image, in the OCI format; REGISTRY is where they go, such as
# ghcr.io/novyalive, which gives ghcr.io/novyalive/hd-core:VERSION. Log in first, with docker or
# skopeo. --plain-http is for a test registry over HTTP. Nothing is published when an archive is
# missing, cannot be read or lacks a platform, nor when the registry has VERSION already with another
# image: a version that someone may have installed does not change. The same images go through again, so
# a run that stopped halfway can go on. On GitHub it gives its step the output `digests`, the digest of
# each image by its name ({"hd-core": "sha256:...", ...}), for the jobs that sign and verify them. DIGESTS
# is that, and --latest moves nothing when VERSION is another image in the registry by then. Needs
# skopeo, which GitHub's runners have, and jq.
set -euo pipefail

latest=
if [ "${1:-}" = --latest ]; then
  latest=1
  shift
fi
plain_http=()
if [ "${1:-}" = --plain-http ]; then
  plain_http=(tls-verify=false)
  shift
fi
if [ $# -ne 3 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 [--plain-http] VERSION DIRECTORY REGISTRY | --latest [--plain-http] VERSION DIGESTS REGISTRY" >&2
  exit 2
fi
version=$1
directory=$2
registry=$3
# shellcheck source=scripts/images.sh
source "$(dirname "$0")/images.sh"

refuse() {
  echo "publish-images: $*" >&2
  exit 1
}

# digest_of IMAGE [OPTION...]: the digest of the image as it is there, for all its platforms.
digest_of() {
  skopeo inspect --raw "${@:2}" "$1" | sha256sum | cut -d ' ' -f 1
}

declare -A digests

# publish IMAGE SOURCE TAG: copies the image from SOURCE, with the digest it has, and checks it.
publish() {
  local target=$registry/$1:$3 published
  skopeo copy --quiet --all --preserve-digests "${plain_http[@]/#/--dest-}" "${@:4}" "$2" "docker://$target"
  published=$(digest_of "docker://$target" "${plain_http[@]/#/--}")
  [ "$published" = "${digests[$1]}" ] \
    || refuse "$target has the digest sha256:$published, not sha256:${digests[$1]}"
  echo "published $target, sha256:$published"
}

if [ -n "$latest" ]; then
  if [[ "$version" == *-* ]]; then
    echo "publish-images: $version is a pre-release: latest stays as it is"
    exit 0
  fi
  # All of them are as they were published before any moves.
  for image in "${images[@]}"; do
    digests[$image]=$(jq -er --arg image "$image" \
      '.[$image] | capture("^sha256:(?<digest>[0-9a-f]{64})$").digest' <<< "$2") \
      || refuse "the digest of $image is not given: latest stays as it is"
    published=$(digest_of "docker://$registry/$image:$version" "${plain_http[@]/#/--}") \
      || refuse "the registry does not have $registry/$image:$version: latest stays as it is"
    [ "$published" = "${digests[$image]}" ] \
      || refuse "$registry/$image:$version is sha256:$published, and not sha256:${digests[$image]}, which was" \
        "published and verified: latest stays as it is"
  done
  for image in "${images[@]}"; do
    publish "$image" "docker://$registry/$image@sha256:${digests[$image]}" latest "${plain_http[@]/#/--src-}"
  done
  exit 0
fi

for image in "${images[@]}"; do
  archive=$directory/$image.tar
  [ -f "$archive" ] || refuse "there is no $archive: nothing is published"
  platforms=$(skopeo inspect --raw "oci-archive:$archive" \
    | jq -r '[.manifests[]?.platform | "\(.os)/\(.architecture)"] | join(" ")') \
    || refuse "$archive cannot be read: nothing is published"
  for architecture in "${architectures[@]}"; do
    [[ " $platforms " == *" linux/$architecture "* ]] \
      || refuse "$archive lacks linux/$architecture: nothing is published"
  done
  digests[$image]=$(digest_of "oci-archive:$archive")
done

# The registry is asked before anything is published, and an answer that is not understood refuses too.
for image in "${images[@]}"; do
  target=$registry/$image:$version
  if answer=$(skopeo inspect --raw "${plain_http[@]/#/--}" "docker://$target" 2>&1 > /dev/null); then
    published=$(digest_of "docker://$target" "${plain_http[@]/#/--}")
    [ "$published" = "${digests[$image]}" ] \
      || refuse "$target is there already and is another image, sha256:$published: nothing is published." \
        "To finish a release that stopped, run again only what failed (gh run rerun <run> --failed);" \
        "for other images, release a new version"
  elif [[ "$answer" != *"manifest unknown"* && "$answer" != *"name unknown"* ]]; then
    refuse "the registry does not say whether it has $target: nothing is published. $answer"
  fi
done

for image in "${images[@]}"; do
  publish "$image" "oci-archive:$directory/$image.tar" "$version"
done
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  for image in "${images[@]}"; do echo "$image sha256:${digests[$image]}"; done \
    | jq -ncR '[inputs | split(" ") | {(.[0]): .[1]}] | add | "digests=\(tojson)"' -r >> "$GITHUB_OUTPUT"
fi
