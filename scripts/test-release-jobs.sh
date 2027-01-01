#!/usr/bin/env bash
# Tests scripts/release-jobs.sh, the check on the jobs of a release, on the workflows as they are and
# then with one thing changed at a time.
#
# Usage:
#   bash scripts/test-release-jobs.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
export WORKFLOWS="$work/workflows"

output=$(WORKFLOWS="$root/.github/workflows" bash "$root/scripts/release-jobs.sh" 2>&1) || problem "$output"
finish "the jobs of a release as they are"

# refused WHAT FILE EDIT TEXT: the workflow FILE with an EDIT of sed is refused, saying TEXT.
refused() {
  local status=0
  rm -rf "$WORKFLOWS"
  cp -r "$root/.github/workflows" "$WORKFLOWS"
  # A workflow that is not there yet is made of the one for CI.
  [ -f "$WORKFLOWS/$2" ] || cp "$WORKFLOWS/ci.yml" "$WORKFLOWS/$2"
  sed -i -E "$3" "$WORKFLOWS/$2"
  if cmp -s "$WORKFLOWS/$2" "$root/.github/workflows/$2"; then problem "the edit changes nothing"; fi
  output=$(bash "$root/scripts/release-jobs.sh" 2>&1) || status=$?
  [ "$status" -eq 1 ] && [[ "$output" == *"$4"* ]] || problem "status $status, without '$4': $output"
  finish "$1"
}
refused "a right for every job" release.yml '/^permissions:/,/^$/ s/contents: read/contents: read\n  id-token: write/' \
  "all may id-token:write"
refused "every right for every job" release.yml '/^permissions:/,/^$/ { s/^permissions:/permissions: write-all/; /contents/d }' \
  "all may permissions: write-all"
refused "a job with one more right" release.yml '/^  latest:/,/^  release:/ s/packages: write/packages: write\n      attestations: write/' \
  "latest may attestations:write"
refused "rights between braces" release.yml '/^  verify:/,/steps:/ { s/permissions:/permissions: { id-token: write }/; /(contents|attestations|packages): read/d }' \
  "verify may     permissions: { id-token: write }"
refused "a new job with a right" release.yml '$ a\  another_one:\n    permissions:\n      contents: write' \
  "another_one may contents:write"
refused "a right for the build" images.yml 's/^  contents: read/  contents: read\n  packages: write/' \
  "images.yml may do more than read"
refused "another workflow that signs" ci.yml 's/^  contents: read/  contents: read\n  id-token: write/' "ci.yml may sign"
refused "a job that signs and runs a script" release.yml \
  '/^  sign-chart:/,/^  sign-files:/ s/^    steps:/    steps:\n      - run: bash scripts\/other.sh/' "sign-chart, which may sign, runs"
refused "a latest that does not wait" release.yml 's/needs: \[images, verify\]/needs: images/' "latest does not wait for verify"
refused "a verification that does not wait for the files" release.yml 's/sign-chart, sign-files\]/sign-chart]/' \
  "verify does not wait for sign-files"
refused "a release that comes out in any case" release.yml 's/^  release:/  release:\n    if: always()/' "something goes on"
refused "an image that is not signed" release.yml 's/hd-zabbix, hd-meshcentral\]/hd-zabbix]/' "sign-images does not have: image:"
refused "a latest that takes what has the version" release.yml 's/"\$DIGESTS" ghcr/ghcr/' "latest does not have: --latest"
refused "a cache of another run" images.yml "0,/\\\$\{\{ inputs\.cache && 'type=gha,scope=hd' \|\| '' \}\}/ s//type=gha,scope=hd/" \
  "images.yml reads a cache in a release"
refused "the caches unless it is asked" images.yml '/^      cache:$/,/default:/ s/default: false/default: true/' \
  "reads the caches unless"
refused "a release that asks for the caches" release.yml 's#^      registry: ghcr.io/novyalive#&\n      cache: true#' "release.yml reads a cache"
refused "an action with a cache of its own" images.yml '/cache-image:/d' "does not say, for docker/setup-qemu-action, cache-image"
for action in ./.github/actions/other someone/other@0000000000000000000000000000000000000000; do
  refused "a job that signs and uses $action" release.yml \
    "/^  sign-chart:/,/^  sign-files:/ s#^    steps:#    steps:\n      - uses: $action#" "sign-chart, which may sign, uses ${action%@*}"
done
refused "a script between braces in a job that signs" release.yml \
  '/^  sign-chart:/,/^  sign-files:/ s/^    steps:/    steps:\n      - { run: make }/' "sign-chart, which may sign, runs"
for trigger in "workflow_dispatch:" "pull_request_target:" "schedule: [{ cron: '0 0 * * *' }]"; do
  refused "a release started by $trigger" release.yml "s/^on:/on:\n  $trigger/" "release.yml is not started by a version tag alone"
done
refused "a release started by any tag" release.yml 's/tags: \["v\*"\]/tags: ["*"]/' "release.yml is not started by a version tag alone"
refused "a release started by a branch too" release.yml 's/^    tags: .*/&\n    branches: [main]/' \
  "release.yml is not started by a version tag alone"
refused "another workflow that signs, named .yaml" other.yaml 's/^  contents: read/  contents: read\n  id-token: write/' \
  "other.yaml may sign"
refused "a cache in a registry, in the short form" images.yml \
  '0,/cache-from: \|/ s##cache-from: ghcr.io/novyalive/hd-cache:main#' "images.yml reads a cache in a release"
refused "a cache in a registry, beside the others" images.yml \
  '0,/cache-from: \|/ s##&\n            registry.example.com/hd:build#' "images.yml reads a cache in a release"
refused "a cache given to a command" images.yml \
  's/^    steps:/    steps:\n      - run: docker buildx build --cache-from registry.example.com\/hd ./' "images.yml reads a cache in a release"

summary
