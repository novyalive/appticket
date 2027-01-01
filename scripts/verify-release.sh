#!/usr/bin/env bash
# Verifies what a release has published and signed, before it is announced, with the commands that
# docs/verifying.md gives to whoever installs the product: they are read from the page and run as they
# are written, with the release's version in place of 1.2.3, so that the page and the release cannot
# differ. .github/workflows/release.yml runs it, and the release goes on only when every command
# succeeds.
#
# Usage:
#   bash scripts/verify-release.sh VERSION DIRECTORY [SECTION...]
#
# DIRECTORY has what the release attaches to itself: hd-compose-VERSION.tar.gz and the bills of
# materials, hd-core-VERSION-amd64.spdx.json and so on; nothing is written in it. The sections are
# those below, all unless some are given. In each, every ```sh block runs, in the order of the page,
# after those of "Before you begin", but for two, which say what to do with the result: the copy to
# registry.example.com and the scan with Grype. The sections left out, on Kubernetes and with Compose,
# are for an install.
# - The commands for the machine without access to the internet run without it, and without an account.
# - Those on the bill of materials of the core for amd64 run for each image and platform, and what the
#   image's signature holds has to be the file that the release attaches.
#
# Environment: GUIDE (docs/verifying.md). Needs gh, signed in or with a token in GH_TOKEN, helm, jq
# and skopeo, which GitHub's runners have. scripts/test-verify-release.sh tests it, with artifacts that
# others have signed.
set -euo pipefail

sections=("The images" "The chart" "The Compose archive" "Without access to the internet"
  "The bills of materials" "Searching for a library")

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"
guide=${GUIDE:-$root/docs/verifying.md}

fail() {
  echo "verify-release: $*" >&2
  exit 1
}
if [ $# -lt 2 ] || [[ "$1" == -* ]]; then
  echo "usage: $0 VERSION DIRECTORY [SECTION...]" >&2
  exit 2
fi
version=$1
files=$(cd "$2" && pwd)
shift 2
[ $# -eq 0 ] || sections=("$@")
# It becomes part of a script.
[[ "$version" =~ ^[0-9A-Za-z.-]+$ ]] || fail "$version is not a version"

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
      # A proxy that is not there keeps what runs here from the network.
      printf '%s\n' '(' 'unset GH_TOKEN GITHUB_TOKEN' "export HOME=$work/home GH_CONFIG_DIR=$work/home" \
        'export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY=' "$text" ')' >> "$work/script"
    elif [ "$section" = "The bills of materials" ]; then
      [[ "$text" != *'> hd-core-amd64.json' ]] || compared=1
      for image in "${images[@]}"; do
        for architecture in amd64 arm64; do
          renamed=${text//hd-core/$image}
          printf '%s\n' "${renamed//amd64/$architecture}" >> "$work/script"
          [[ "$text" != *'> hd-core-amd64.json' ]] || printf '%s\n' \
            "diff <(jq -S . '$image-$architecture.json') <(jq -S . '$image-$version-$architecture.spdx.json') > /dev/null" \
            >> "$work/script"
        done
      done
    else
      printf '%s\n' "$text" >> "$work/script"
    fi
  done
  [ "$section" != "The bills of materials" ] || [ -n "$compared" ] \
    || fail "$guide does not write the bill of materials that an image is signed with into hd-core-amd64.json"
done

gh --version | sed -n 1p
(cd "$work/release" && bash "$work/script") || fail "the release is not as its signatures say: it is not to be announced"
echo "verify-release: every command of ${guide##*/} says that $version is what its release has built"
