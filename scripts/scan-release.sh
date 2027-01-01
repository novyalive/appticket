#!/usr/bin/env bash
# Scans the images of the latest release, as published, with the rules of a release
# (scripts/scan-images.sh): it fails, with the list, when one has a known vulnerability that a new
# version would fix. .github/workflows/advisories.yml runs it every week.
#
# The latest release is the one GitHub says: the last final version, not a pre-release.
#
# Usage:
#   bash scripts/scan-release.sh [--show] [--plain-http]
#
# The options are those of scripts/scan-images.sh. Environment: GITHUB_REPOSITORY
# (novyalive/appticket) and REGISTRY (ghcr.io/novyalive). Needs gh, with a token in GH_TOKEN or
# signed in, and what scripts/scan-images.sh needs. scripts/test-publish-images.sh tests it.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=scripts/images.sh
source "$here/images.sh"

tag=$(gh release view --repo "${GITHUB_REPOSITORY:-novyalive/appticket}" --json tagName --jq .tagName) || tag=
if [ -z "$tag" ]; then
  echo "scan-release: GitHub does not say which release is the latest: nothing has been scanned" >&2
  exit 1
fi

echo "The latest release is $tag."
published=()
for image in "${images[@]}"; do
  published+=("${REGISTRY:-ghcr.io/novyalive}/$image:${tag#v}")
done
bash "$here/scan-images.sh" "$@" "${published[@]}"
