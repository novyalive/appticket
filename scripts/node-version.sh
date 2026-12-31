#!/usr/bin/env bash
# Checks that Node.js has the same major version wherever it is written: the image that builds the
# UI (deploy/Dockerfile), each setup-node step of the workflows, the types the UI is checked with
# (web/package.json) and docs/development.md. An update of one, as Dependabot proposes, does not
# change the others.
#
# Usage:
#   bash scripts/node-version.sh
#
# Environment: REPO, the repository to read (this one). It exits with 1 when one differs from the
# image's or is not found, or when a setup-node step has none. scripts/test-fixed-versions.sh tests it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
cd "${REPO:-$root}"

dockerfile=deploy/Dockerfile
version=$(sed -nE 's|^FROM .*/node:([0-9]+)\..*|\1|p' "$dockerfile")
[[ "$version" =~ ^[0-9]+$ ]] || problem "$dockerfile: no image of Node.js with its version"

# expect FILE PATTERN: FILE names Node.js, as the sed -E PATTERN finds it, with its major version as
# the only group, and each time with the image's.
expect() {
  local found
  found=$(sed -nE "s~.*$2.*~\\1~p" "$1" | sort -u)
  [ "$found" = "$version" ] \
    || problem "$1: Node.js ${found:-not found}, where $dockerfile has ${version:-none}"
}

setups=0
for workflow in .github/workflows/*; do
  grep -qi 'actions/setup-node@' "$workflow" || continue
  setups=$((setups + 1))
  steps=$(grep -ci 'actions/setup-node@' "$workflow")
  versions=$(grep -cE '^ *node-version: ' "$workflow" || true)
  [ "$steps" -eq "$versions" ] \
    || problem "$workflow: $steps setup-node steps, and $versions give a node-version"
  expect "$workflow" 'node-version: *([^ ]*)'
done
[ "$setups" -gt 0 ] || problem "no workflow has a setup-node step"
expect web/package.json '"@types/node": "([^".]*)'
expect docs/development.md 'Node\.js ([0-9]*)'
finish "Node.js ${version:-unknown} in every file that names it"

summary
