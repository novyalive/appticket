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
      - uses: docker/setup-qemu-action@$commit # v4
        with:
          platforms: arm64
          image: docker.example.com/emulator:1.2@$digest
      - name: The builder
        uses: docker/setup-buildx-action@$commit # v4
        with:
          driver-opts: image=docker.example.com/builder:1.2@$digest
      - uses: azure/setup-helm@$commit # v5
        with:
          version: v4.3.3
      - uses: example/build@$commit # v1
        with:
          build-contexts: base=docker-image://docker.example.com/base:1@$digest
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
ADD --chown=1:1 --checksum=$digest https://example.com/tool-1.2.tar.gz /d
ADD e /e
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
- &step uses: example/action@v1~does not read
- !!map {uses: example/action@v1}~does not read
- ? uses~does not read
- *step~does not read
- "us\\x65s": example/action@v1~does not read
- { "us\\x65s": example/action@v1 }~does not read
- "uses":example/action@v1~by its commit
- [uses: example/action@v1]~on a line of its own
- with: { build-contexts: base=docker-image://docker.example.com/base:1 }~its digest
- run: docker buildx build --build-context base=docker-image://docker.example.com/base:1 .~its digest
- uses: docker/setup-qemu-action@$commit # v4~its image
- uses: docker/setup-buildx-action@$commit # v4~driver-opts
- uses: azure/setup-helm@$commit # v5~its version
CASES

# A tool that an action brings, by what the step gives the action.
while IFS='~' read -r tool input says; do
  good
  printf 'jobs:\n  a:\n    steps:\n      - uses: %s@%s # v4\n        with:\n          %s\n      - run: true\n' \
    "$tool" "$commit" "$input" > "$workflow"
  refused "$tool with $input" "ci.yml:" "$says"
done <<CASES
docker/setup-qemu-action~platforms: arm64~its image
Docker/Setup-QEMU-Action~platforms: arm64~its image
docker/setup-buildx-action~append: [{name: x, driver-opts: image=docker.example.com/builder:1}]~does not read
docker/setup-qemu-action~image: docker.example.com/emulator:latest~its digest
docker/setup-buildx-action~driver-opts: network=host~driver-opts
docker/setup-buildx-action~driver-opts: image=docker.example.com/builder:1~its digest
azure/setup-helm~version: latest~its version
azure/setup-helm~version: v4~its version
CASES
good
printf 'jobs:\n  a:\n    steps:\n      - uses: azure/setup-helm@%s # v5\n      - uses: example/action@%s # v1\n        with:\n          version: v4.3.3\n' \
  "$commit" "$commit" > "$workflow"
refused "the version given to the next step" "ci.yml:4: " "its version"
good
printf 'jobs:\n  a: {runs-on: x, container: docker.example.com/builder:1.2}\n' > "$workflow"
refused "a job between braces" "ci.yml:2: " "on a line of its own"
good
printf 'jobs:\n  a:\n    container:\n      &i image: docker.example.com/builder:1.2\n' > "$workflow"
refused "an anchor before a container's image" "ci.yml:4: " "does not read"
good
printf 'jobs:\n  a:\n    steps: # a comment\r      - uses: example/action@v1\n' > "$workflow"
refused "a line that ends within another" "ci.yml:3: " "does not read"
good
accented=$'perch\303\251.yml'
printf 'jobs:\n  a:\n    steps:\n      - uses: example/action@v1\n' > "$REPO/.github/workflows/$accented"
refused "a workflow with an accent in its name" "$accented:4: " "by its commit"
rm "$REPO/.github/workflows/$accented"

good
sed -i "s|image: docker.example.com/builder.*|image: docker.example.com/builder:1.2|" "$workflow"
refused "a job's container without a digest" "ci.yml:8: " "its digest"
good
printf 'jobs:\n  a:\n    container: docker.example.com/builder:1.2\n' > "$workflow"
refused "a job's container on one line" "ci.yml:3: " "its digest"
good
printf 'jobs:\n  a:\n    container: { image: docker.example.com/builder:1.2 }\n' > "$workflow"
refused "a job's container between braces" "ci.yml:3: " "on a line of its own"
good
sed -i 's|uses: example/workflows.*|uses: example/workflows/.github/workflows/build.yml@main|' "$workflow"
refused "a reusable workflow by branch" "ci.yml:39: " "by its commit"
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
ADD https://example.com/tool-1.2.tar.gz /a~its checksum
ADD --chown=1:1 HTTP://example.com/tool-1.2.tar.gz /a~its checksum
ADD --checksum=sha256:0123 https://example.com/tool-1.2.tar.gz /a~its checksum
ADD --checksum=\$SUM https://example.com/tool-1.2.tar.gz /a~its checksum
ADD ["https://example.com/tool-1.2.tar.gz", "/a"]~its checksum
ADD \$TOOL /a~a variable
ADD https://github.com/example/tool.git#v1.2 /a~its checksum
ADD git@example.com:tool.git /a~its checksum
ONBUILD COPY --from=docker.example.com/tools:1 /a /a~its digest
RUN --mount=type=bind,from=docker.example.com/tools:1,target=/t true~its digest
RUN --mount=type=bind,From=docker.example.com/tools:1,target=/t true~its digest
RUN --mount=type=bind,"from=docker.example.com/tools:1",target=/t true~its digest
RUN --mount=target=/t,'from=docker.example.com/tools:1' true~its digest
RUN <<END~here-document
COPY <<-"END" /a~here-document
CASES
good
printf '\357\273\277FROM docker.example.com/debian:13.7\n' > "$dockerfile"
refused "a Dockerfile that starts with a byte order mark" "images/Dockerfile:1: " "its digest"
good
printf 'FROM scratch AS a\nRUN <<END\nFROM scratch AS tool\nEND\nFROM tool\n' > "$dockerfile"
refused "a stage named in the text of a here-document" "images/Dockerfile:2: " "here-document"
good
printf '# escape=`\nFROM scratch\n' > "$dockerfile"
refused "another escape character" "images/Dockerfile:1: " "escape"
good
printf '//syntax=docker.example.com/dockerfile:1\nFROM scratch\n' > "$dockerfile"
refused "the image that reads the Dockerfile, after slashes" "images/Dockerfile:1: " "its digest"

good
printf 'FROM \\\n  docker.example.com/debian:13.7\n' > "$dockerfile"
refused "an instruction over two lines" "images/Dockerfile:1: " "its digest"
good
printf 'FROM scratch\nCOPY --fr\\\nom=docker.example.com/tools:1 /a /a\n' > "$dockerfile"
refused "an option over two lines" "images/Dockerfile:2: " "its digest"
good
printf '{"syntax": "docker.example.com/dockerfile:1"}\nFROM scratch\n' > "$dockerfile"
refused "the image that reads the Dockerfile, between braces" "images/Dockerfile:1: " "does not read"
good
sed -i '1s|.*|# syntax=docker.example.com/dockerfile:1|' "$dockerfile"
refused "the image that reads the Dockerfile" "images/Dockerfile:1: " "its digest"
good
for name in Containerfile Dockerfile.arm tools.dockerfile Dockerfile-dev Dockerfile_x x.docker lower/dockerfile; do
  mkdir -p "$(dirname "$REPO/images/$name")"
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

# The images that a script runs on what is published.
mkdir -p "$REPO/scripts"
# shellcheck disable=SC2016 # the script's own text
for image in docker.example.com/scanner:1.2 docker.example.com/scanner:latest \
  "docker.example.com/scanner@$digest" '${SCANNER:-docker.example.com/scanner:latest}' \
  '"${SCANNER-docker.example.com/scanner:1.2}"' "\"docker.example.com/scanner:1.2\" # a comment"; do
  good
  printf 'set -e\nscanner_image=%s\n' "$image" > "$REPO/scripts/scan.sh"
  refused "a script's image, $image" "scripts/scan.sh:2: " "sha256"
done
good
# shellcheck disable=SC2016 # the script's own text
echo 'scanner_image=$SCANNER' > "$REPO/scripts/scan.sh"
refused "a script's image through a variable" "scripts/scan.sh:1: " "through a variable"
cat > "$REPO/scripts/scan.sh" <<SCRIPT
scanner_image=docker.example.com/scanner:1.2@$digest
core_image=\${1:?usage}
other_image="\${OTHER:-docker.example.com/scanner:1.2@$digest}"
SCRIPT
taken "a script's image fixed to its digest, and one that whoever runs it gives"
sum=${digest#sha256:}
for checksum in "" "tool_sha256=" "tool_sha256=${sum%?}" "other_sha256=$sum" "tool_sha256=\$(sha256sum tool)"; do
  printf 'tool_url=https://example.com/tool-1.2\n%s\n' "$checksum" > "$REPO/scripts/scan.sh"
  refused "a tool that a script downloads, with $checksum" "scripts/scan.sh:1: " "not fixed to its checksum"
done
printf 'tool_url=https://example.com/tool-1.2\ntool_sha256=%s\n' "$sum" > "$REPO/scripts/scan.sh"
taken "a tool that a script downloads, with its checksum"
rm -r "$REPO/scripts"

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
.github/workflows/ci.yml~0,/node-version/{/node-version/d}
docs/development.md~s|Node.js [0-9]+|Node.js 99|
docs/development.md~s|Node.js [0-9]+|Node.js|
CASES

summary
