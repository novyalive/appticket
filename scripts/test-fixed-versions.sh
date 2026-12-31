#!/usr/bin/env bash
# Tests scripts/fixed-versions.sh and scripts/node-version.sh, which CI runs, in a throwaway
# repository: they take what is fixed as they ask, and refuse, naming the file and its line, an
# action by tag or branch, a base image without a digest and a Node.js of another version.
#
# Usage:
#   bash scripts/test-fixed-versions.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export REPO="$work/repo"
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"

commit=0123456789abcdef0123456789abcdef01234567
digest=sha256:$(printf '%064d' 7)

mkdir -p "$REPO/.github/workflows" "$REPO/.github/actions/local" "$REPO/images"
git init -q "$REPO"

# Writes the workflow and the Dockerfile that the check takes; a case then changes one of them.
good() {
  cat > "$REPO/.github/workflows/ci.yml" <<YAML
# uses: example/comment@v1
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    container:
      image: docker.example.com/builder:1.2@$digest
    services:
      db:
        image: docker.example.com/database:18
    steps:
      - uses: example/action@$commit # v1.2.3
      - name: With a path, quoted
        uses: "example/actions/deep/er@$commit" # v2.0.0-rc.1
      - uses: ./.github/actions/local
      - uses: docker://docker.example.com/tool:3@$digest
      - run: |
          echo "a script's text is not a step's key:"

          uses: example/text@v1
      - name: >-
          uses: example/text@v1
  called:
    uses: example/workflows/.github/workflows/build.yml@$commit # v4
  local:
    uses: ./.github/workflows/ci.yml
YAML
  cat > "$REPO/.github/actions/local/action.yml" <<YAML
runs:
  using: composite
  steps:
    - uses: example/action@$commit # v1.2.3
YAML
  cat > "$REPO/images/Dockerfile" <<DOCKER
# syntax=docker.example.com/dockerfile:1.7@$digest
# FROM docker.example.com/comment:1
FROM --platform=\$BUILDPLATFORM docker.example.com/node:24.1-slim@$digest AS web
RUN echo from docker.example.com/text:1
FROM docker.example.com:5000/team/rust:1.2@$digest AS Build
COPY --from=web /a /a
COPY --chown=1:1 --from=0 /b /b
COPY --from=docker.example.com/tools:1@$digest /c /c
from \\
  # a comment between
  build
FROM scratch
COPY --from=build /out /out
DOCKER
}

# Checks that the script takes the repository as it is; $1 names the case.
taken() {
  local status=0 output
  output=$(bash "$root/scripts/$script" 2>&1) || status=$?
  [ "$status" -eq 0 ] || problem "refused (status $status): $output"
  finish "$1"
}

# Checks that the script refuses the repository, saying each of the texts given after the name $1.
refused() {
  local status=0 output name=$1 text
  shift
  output=$(bash "$root/scripts/$script" 2>&1) || status=$?
  [ "$status" -eq 1 ] || problem "status $status, not 1: $output"
  for text in "$@"; do
    [[ "$output" == *"$text"* ]] || problem "does not say '$text': $output"
  done
  finish "$name"
}

script=fixed-versions.sh
workflow="$REPO/.github/workflows/ci.yml"
action="$REPO/.github/actions/local/action.yml"
dockerfile="$REPO/images/Dockerfile"

good
taken "actions by commit with their version, and images by digest with their tag"

# Each step, alone in a workflow whose fifth line it is.
while IFS='~' read -r step says; do
  good
  printf 'on: push\njobs:\n  a:\n    steps:\n      %s\n' "$step" > "$workflow"
  refused "a step: $step" ".github/workflows/ci.yml:5: " "$says"
done <<CASES
- uses: example/action@v1~by its commit
- uses: example/action@v1.2.3~by its commit
- uses: example/action@main~by its commit
- uses: example/action~by its commit
- uses: example/action@${commit:0:12} # v1.2.3~by its commit
- uses: example/action@${commit}0 # v1.2.3~by its commit
- uses: example/action@v1 # $commit~by its commit
- uses: \${{ matrix.action }}~by its commit
- uses:~by its commit
- uses: >-~by its commit
- uses: *action~by its commit
- 'uses' : "example/action@v1"~by its commit
- {uses: example/action@v1}~on a line of its own
- { name: x, "uses": example/action@$commit }~on a line of its own
- uses: example/action@$commit~its version
- uses: example/action@$commit # the latest~its version
- uses: example/action@$commit # stable~its version
- uses: example/action@$commit # v1.2.3, the last~its version
- uses: docker://docker.example.com/tool:3~its digest
- uses: docker://docker.example.com/tool@$digest~its tag
- uses: ./elsewhere/action~not in this repository
CASES

good
sed -i "s|image: docker.example.com/builder.*|image: docker.example.com/builder:1.2|" "$workflow"
refused "a job's container without a digest" "ci.yml:8: " "its digest"
good
printf 'jobs:\n  a:\n    container: docker.example.com/builder:1.2\n' > "$workflow"
refused "a job's container on one line" "ci.yml:3: " "its digest"
good
printf 'jobs:\n  a:\n    container: { image: docker.example.com/builder:1.2 }\n' > "$workflow"
refused "a job's container between braces" "ci.yml:3: " "its digest"
good
sed -i 's|uses: example/workflows.*|uses: example/workflows/.github/workflows/build.yml@main|' "$workflow"
refused "a reusable workflow by branch" "ci.yml:25: " "by its commit"
good
printf 'jobs:\r\n  a:\r\n    steps:\r\n      - uses: example/action@v1\r\n' > "$workflow"
refused "lines that end as on Windows" "ci.yml:4: " "by its commit"
good
printf 'jobs:\n  a:\n    steps:\n      - run: |\n          true\n        uses: example/action@v1\n' > "$workflow"
refused "a key after a script" "ci.yml:6: " "by its commit"
good
printf 'jobs:\n  a:\n    steps: # as a script: |\n      - uses: example/action@v1\n' > "$workflow"
refused "a comment that ends as a script starts" "ci.yml:4: " "by its commit"
good
sed -i 's|uses: .*|uses: example/action@v1|' "$action"
refused "a step of a local action" ".github/actions/local/action.yml:4: " "by its commit"
good
printf 'runs:\n  using: docker\n  image: docker://docker.example.com/tool:3\n' > "$action"
refused "the image of a local action" "action.yml:3: " "its digest"
good
printf 'runs:\n  using: docker\n  image: Dockerfile\n' > "$action"
taken "a local action built from a Dockerfile, which is checked itself"

# Each instruction, alone after a stage in a Dockerfile whose third line it is.
while IFS='~' read -r line says; do
  good
  printf 'FROM docker.example.com/base:1@%s AS base\nARG BASE=base\n%s\n' "$digest" "$line" > "$dockerfile"
  refused "a Dockerfile: $line" "images/Dockerfile:3: " "$says"
done <<CASES
FROM docker.example.com/debian:13.7~its digest
FROM docker.example.com/debian~its digest
FROM --platform=linux/amd64 docker.example.com/debian:13.7 AS later~its digest
  from docker.example.com/debian:13.7~its digest
FROM docker.example.com/debian@$digest~its tag
FROM docker.example.com:5000/debian@$digest~its tag
FROM docker.example.com/debian:13.7@sha256:0123~its digest
FROM \$BASE~a variable
FROM docker.example.com/debian:\${VERSION}@$digest~a variable
FROM later~its digest
COPY --from=docker.example.com/tools:1 /a /a~its digest
COPY --chown=1:1 --from=docker.example.com/tools:1 /a /a~its digest
ADD --from=docker.example.com/tools:1 /a /a~its digest
COPY --from=1 /a /a~its digest
ONBUILD COPY --from=docker.example.com/tools:1 /a /a~its digest
RUN --mount=type=bind,from=docker.example.com/tools:1,target=/t true~its digest
CASES

good
printf 'FROM \\\n  docker.example.com/debian:13.7\n' > "$dockerfile"
refused "an instruction over two lines" "images/Dockerfile:1: " "its digest"
good
sed -i '1s|.*|# syntax=docker.example.com/dockerfile:1|' "$dockerfile"
refused "the image that reads the Dockerfile" "images/Dockerfile:1: " "its digest"
good
for name in Containerfile Dockerfile.arm tools.dockerfile; do
  echo 'FROM docker.example.com/debian:13.7' > "$REPO/images/$name"
  refused "a file named $name" "images/$name:1: " "its digest"
  rm "$REPO/images/$name"
done
good
rm "$dockerfile"
refused "nothing to check is no success" "no Dockerfile"
good
mv "$workflow" "$work/kept.yml"
refused "nothing to check is no success, of the workflows either" "no workflow"
mv "$work/kept.yml" "$workflow"

# Node.js: the files of this repository that name its version, each changed alone.
script=node-version.sh
rm -rf "$REPO/.github" "$REPO/images"
node_files() {
  (cd "$root" && git ls-files -- .github/workflows deploy/Dockerfile web/package.json docs/development.md) \
    | while IFS= read -r file; do
      mkdir -p "$REPO/$(dirname "$file")"
      cp "$root/$file" "$REPO/$file"
    done
}
node_files
taken "one major version of Node.js in all the files"
while IFS='~' read -r file change; do
  node_files
  sed -i -E "$change" "$REPO/$file"
  if cmp -s "$root/$file" "$REPO/$file"; then problem "the case changes nothing in $file"; fi
  refused "another Node.js in $file" "$file"
done <<'CASES'
deploy/Dockerfile~s|(library/node:)[0-9]+|\199|
.github/workflows/docs-site.yml~s|(node-version: )[0-9]+|\199|
.github/workflows/ci.yml~s|(node-version: )[0-9]+|\1lts/*|
web/package.json~s|("@types/node": ")[0-9]+|\199|
docs/development.md~s|Node.js [0-9]+|Node.js 99|
docs/development.md~s|Node.js [0-9]+|Node.js|
CASES

summary
