#!/usr/bin/env bash
# Publishes the Helm chart to an OCI registry with a release's version, after checking that the
# version agrees with the chart. The release workflow runs it on a version tag
# (.github/workflows/release.yml) and CI runs it against a throwaway registry
# (scripts/test-publish-chart.sh).
#
# VERSION is the tag without its `v`: 1.2.3, or 1.2.3-rc.1 for a pre-release. It agrees with the
# chart when Chart.yaml's `version` is the same or, for a pre-release, is the version the
# pre-release leads to (1.2.3-rc.1 can be cut while Chart.yaml says 1.2.3). Chart.yaml's
# `appVersion` must be the same as its `version`. The published chart has VERSION as both: its
# default image tags are its appVersion, and a release publishes the images under VERSION.
#
# What is published under a version does not change. Helm packages the same chart into other bytes
# each time, so when the registry has VERSION already, as when a run that stopped after the push goes
# on, the chart there stays if its files are the same, and another one is refused.
#
# Usage:
#   bash scripts/publish-chart.sh VERSION REGISTRY [OUTDIR]
#                                                    check, package and push to REGISTRY
#                                                    (oci://ghcr.io/novyalive/charts), which gives
#                                                    REGISTRY/hd:VERSION; log in first with
#                                                    `helm registry login`. OUTDIR gets hd-VERSION.tgz
#                                                    as it is in the registry
#   bash scripts/publish-chart.sh --check VERSION    only check; needs no Helm
#
# --plain-http before VERSION pushes over HTTP, for a test registry. On GitHub it gives its step the
# output `digest`, that of the chart in the registry, for the job that signs it.
# Environment: CHART (the chart's directory, deploy/chart).
set -euo pipefail

usage() {
  echo "usage: $0 [--plain-http] VERSION REGISTRY [OUTDIR] | --check VERSION" >&2
  exit 2
}

refuse() {
  echo "publish-chart: $*" >&2
  exit 1
}

check_only=
plain_http=()
case "${1:-}" in
  --check) check_only=1; shift ;;
  --plain-http) plain_http=(--plain-http); shift ;;
esac
version=${1:-}
registry=${2:-}
[ -n "$version" ] || usage
if [ -n "$check_only" ]; then
  [ $# -eq 1 ] || usage
else
  { [ $# -eq 2 ] || [ $# -eq 3 ]; } && [ -n "$registry" ] || usage
fi

chart=${CHART:-$(cd "$(dirname "$0")/.." && pwd)/deploy/chart}

# A field of Chart.yaml, without its quotes or a comment after it.
field() {
  sed -n "s/^$1: *//p" "$chart/Chart.yaml" | sed 's/[[:space:]]*#.*$//' | tr -d "\"'\r"
}

# Semantic Versioning 2 without build metadata, which a registry's tag cannot carry: numbers
# without leading zeros and, for a pre-release, identifiers that are not empty.
number='(0|[1-9][0-9]*)'
identifier="($number|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
[[ $version =~ ^$number\.$number\.$number(-$identifier(\.$identifier)*)?$ ]] \
  || refuse "$version is not a version (1.2.3, or 1.2.3-rc.1 for a pre-release)"

chart_version=$(field version)
chart_app_version=$(field appVersion)
[ -n "$chart_version" ] || refuse "no version in $chart/Chart.yaml"
[ "$chart_app_version" = "$chart_version" ] \
  || refuse "the chart's appVersion $chart_app_version differs from its version $chart_version"

# What a pre-release leads to: 1.2.3 for 1.2.3-rc.1. A final version is its own.
final=${version%%-*}
if [ "$version" != "$chart_version" ] && { [ "$final" = "$version" ] || [ "$final" != "$chart_version" ]; }; then
  refuse "version $version disagrees with the chart's version $chart_version: set version and" \
    "appVersion in Chart.yaml to ${final} before tagging"
fi
echo "publish-chart: version $version agrees with the chart's version $chart_version"
[ -z "$check_only" ] || exit 0

package=$(mktemp -d)
trap 'rm -rf "$package"' EXIT
helm package "$chart" -d "$package" --version "$version" --app-version "$version"
published=$registry/hd
mkdir "$package/there" "$package/ours" "$package/theirs"
if answer=$(helm pull "$published" --version "$version" -d "$package/there" "${plain_http[@]}" 2>&1); then
  tar -xzf "$package/hd-$version.tgz" -C "$package/ours"
  tar -xzf "$package/there/hd-$version.tgz" -C "$package/theirs"
  diff -r "$package/ours" "$package/theirs" \
    || refuse "$published:$version is there already and is another chart: nothing is published." \
      "For another chart, release a new version"
  echo "publish-chart: $published:$version is there already, and stays"
  mv "$package/there/hd-$version.tgz" "$package/hd-$version.tgz"
elif [[ "$answer" == *"not found"* ]]; then
  answer=$(helm push "$package/hd-$version.tgz" "$registry" "${plain_http[@]}" 2>&1) \
    || refuse "$published:$version has not been published: $answer"
else
  refuse "the registry does not say whether it has $published:$version: nothing is published. $answer"
fi
echo "$answer"
# Helm says it after a push and after a pull alike.
digest=$(sed -n 's/^Digest: *\(sha256:[0-9a-f]*\)$/\1/p' <<< "$answer")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || refuse "Helm does not say the digest of $published:$version"
[ -z "${GITHUB_OUTPUT:-}" ] || echo "digest=$digest" >> "$GITHUB_OUTPUT"
if [ -n "${3:-}" ]; then
  mkdir -p "$3"
  mv "$package/hd-$version.tgz" "$3/"
fi
