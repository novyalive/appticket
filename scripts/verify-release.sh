#!/usr/bin/env bash
# Verifies what a release has published and signed, before it is announced, with the commands that
# docs/verifying.md gives to whoever installs the product: they are read from the page and run as they
# are written, with the release's version in place of 1.2.3, so that the page and the release cannot
# differ. Beside them it checks that what has this version in the registry is what the release published,
# by its digest, and that this digest is signed. .github/workflows/release.yml runs it, and the release
# goes on only when all of it succeeds.
#
# Usage:
#   bash scripts/verify-release.sh VERSION DIRECTORY PUBLISHED [SECTION...]
#
# DIRECTORY has what the release attaches to itself: hd-compose-VERSION.tar.gz and the bills of
# materials, hd-core-VERSION-amd64.spdx.json and so on; nothing is written in it. PUBLISHED is a file
# with a line for each image and for the chart, as they were published:
# ghcr.io/novyalive/hd-core@sha256:... The sections are those below, all unless some are given. In each,
# every ```sh block runs, in the order of the page, after those of "Before you begin", but for two, which
# say what to do with the result: the copy to registry.example.com and the scan with Grype. The sections
# left out, on Kubernetes and with Compose, are for an install.
# - The commands for the machine without access to the internet run without it, and without an account.
# - Those on the bill of materials of the core for amd64 run for each image and platform, and what the
#   image's signature holds has to be the file that the release attaches, and neither of them empty.
#
# Environment: GUIDE (docs/verifying.md). Needs gh, signed in or with a token in GH_TOKEN, helm, jq
# and skopeo, which GitHub's runners have. scripts/test-verify-release.sh tests it, with artifacts that
# others have signed.
set -euo pipefail

sections=("The images" "The chart" "The Compose archive" "The signatures in the registry"
  "Without access to the internet" "The bills of materials" "Searching for a library")

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"
guide=${GUIDE:-$root/docs/verifying.md}

fail() {
  echo "verify-release: $*" >&2
  exit 1
}
if [ $# -lt 3 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 VERSION DIRECTORY PUBLISHED [SECTION...]" >&2
  exit 2
fi
version=$1
files=$(cd "$2" && pwd)
mapfile -t published < "$3"
shift 3
# They become part of a script.
[[ "$version" =~ ^[0-9A-Za-z.-]+$ ]] || fail "$version is not a version"
[ ${#published[@]} -gt 0 ] || fail "there is nothing that was published"
for reference in "${published[@]}"; do
  [[ "$reference" =~ ^[0-9a-z./:_-]+@sha256:[0-9a-f]{64}$ ]] || fail "'$reference' is not an image or a chart by its digest"
done
if [ $# -gt 0 ]; then
  sections=("$@")
else
  for name in "${images[@]}" charts/hd; do
    [[ " ${published[*]}" == *"/$name@"* ]] || fail "the digest with which $name was published is not given"
  done
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/blocks" "$work/home" "$work/release"
cp "$files"/* "$work/release/"

# blocks SECTION: writes each ```sh block under that heading, up to the next one, into a file of its
# own and prints their names.
blocks() {
  awk -v section="$1" -v to="$work/blocks/${1// /-}" '
    /^```/ && inside { inside = 0; close(file); next }
    inside { print > file; next }
    /^```/ { if (here && $0 == "```sh") { inside = 1; file = to "-" ++count; print file } else if (here) other = 1; next }
    /^##+ / { sub(/^#+ /, ""); here = $0 == section; if (here) found++ }
    END { exit !(found == 1 && count > 0 && !inside && !other) }' <(tr -d '\r' < "$guide") \
    || fail "$guide has no section \"$1\" with commands, or more than one, or a block that is not \`\`\`sh"
}

setup=$(blocks "Before you begin")
[ "$(grep -c '^version=1\.2\.3$' "$setup")" = 1 ] || fail "$guide does not set version=1.2.3 in Before you begin"
{
  echo 'set -euo pipefail'
  sed "s/^version=1\.2\.3$/version=$version/" "$setup"
  # Each command shows in the log of the release.
  echo 'set -x'
} > "$work/script"

for section in "${sections[@]}"; do
  compared=
  listed=$(blocks "$section")
  for block in $listed; do
    text=$(cat "$block")
    if [[ "$text" == grype\ * || "$text" == *registry.example.com* ]]; then
      continue
    elif [[ "$text" == *--custom-trusted-root* ]]; then
      # A proxy that is not there keeps what runs here from the network, and nothing is in the cache.
      printf '%s\n' '(' 'unset GH_TOKEN GITHUB_TOKEN' \
        "export HOME=$work/home GH_CONFIG_DIR=$work/home XDG_CACHE_HOME=$work/home" \
        'export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY=' "$text" ')' >> "$work/script"
    elif [ "$section" = "The bills of materials" ]; then
      [[ "$text" != *'> hd-core-amd64.json' ]] || compared=1
      for image in "${images[@]}"; do
        for architecture in "${architectures[@]}"; do
          renamed=${text//hd-core/$image}
          printf '%s\n' "${renamed//amd64/$architecture}" >> "$work/script"
          # Each on its own: what is not there, or is null, is not taken for the same as nothing.
          [[ "$text" != *'> hd-core-amd64.json' ]] || printf '%s\n' \
            "jq -eS . '$image-$architecture.json' > signed.json" \
            "jq -eS . '$image-$version-$architecture.spdx.json' > attached.json" \
            'diff signed.json attached.json > /dev/null' >> "$work/script"
        done
      done
    else
      printf '%s\n' "$text" >> "$work/script"
    fi
  done
  [ "$section" != "The bills of materials" ] || [ -n "$compared" ] \
    || fail "$guide does not write the bill of materials that an image is signed with into hd-core-amd64.json"
done

# What the version names in the registry can change after it was signed: the digests cannot.
printf "signed 'oci://%s'\n" "${published[@]}" >> "$work/script"

gh --version | sed -n 1p
(cd "$work/release" && bash "$work/script") || fail "the release is not as its signatures say: it is not to be announced"
for reference in "${published[@]}"; do
  tagged=${reference%@*}:$version
  found=$(skopeo inspect --raw "docker://$tagged" | sha256sum | cut -d ' ' -f 1) || fail "the registry does not have $tagged"
  [ "$found" = "${reference#*@sha256:}" ] \
    || fail "$tagged is sha256:$found, and not ${reference#*@}, which the release has published: it is not to be announced"
done
echo "verify-release: every command of ${guide##*/} says that $version is what its release has built"
