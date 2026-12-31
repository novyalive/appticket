#!/usr/bin/env bash
# Tests what scripts/scan-clean.sh --commit says of a commit's author, in a throwaway repository:
# it takes Dependabot's commits that change only the files its updates are made in, with the message
# they usually have, and refuses them as soon as anything else changes; everyone else's are checked
# as they were before that exception. CI runs it.
#
# Usage:
#   bash scripts/test-scan-clean.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"

export SCAN_DENYLIST=none
export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --file "$GIT_CONFIG_GLOBAL" init.defaultBranch main
mkdir "$work/repo"
cd "$work/repo"
git init -q
git config core.autocrlf false
git config core.symlinks true

novyadev='novyadev <375375036+novyadev@users.noreply.github.com>'
dependabot='dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>'
# Who commits what is made on GitHub's site. Two strings, here and below, so that the scan of this
# file does not take them for addresses that do not belong in the repository.
github='GitHub <noreply@''github.com>'
someone='Ada Example <ada@example.com>'

# What Dependabot writes: the links that compare two versions of a package read as e-mail addresses,
# and the last line has one.
usual='Bump the site-packages group in /site with 2 updates

Bumps the site-packages group in /site with 2 updates: [astro](https://github.com/withastro/astro) and [@example/tool](https://github.com/example/tool).


Updates `astro` from 7.5.5 to 7.5.6
- [Release notes](https://github.com/withastro/astro/releases)
- [Commits](https://github.com/withastro/astro/compare/astro@''7.5.5...astro@''7.5.6)

Updates `@example/tool` from 1.2.3 to 1.2.4
- [Commits](https://github.com/example/tool/compare/@example/tool@''1.2.3...@example/tool@''1.2.4)

---
updated-dependencies:
- dependency-name: astro
  dependency-version: 7.5.6
  dependency-type: direct:development
  update-type: version-update:semver-patch
  dependency-group: site-packages
...

Signed-off-by: dependabot[bot] <support@''github.com>'

# Those of this repository, so that one that the check does not know yet fails the first case.
mapfile -t dependency_files < <(git -C "$root" ls-files \
  | grep -E '(^|/)(Cargo\.(toml|lock)|package(-lock)?\.json|Dockerfile)$|^\.github/workflows/')
other_files=(README.md .github/dependabot.yml .github/workflows/scripts/run.sh .cargo/audit.toml
  core/build.rs core/src/Cargo.toml addons/zabbix/src/Cargo.toml web/vite.config.ts
  web/src/package.json web/.npmrc scripts/scan-clean.sh dev/Dockerfile deploy/Dockerfile.md
  "xdeploy/Dockerfile" "web/package.json.orig")
for file in "${dependency_files[@]}" "${other_files[@]}"; do
  mkdir -p "$(dirname "$file")"
  echo "$file, first" > "$file"
done

# commit AUTHOR COMMITTER MESSAGE: commits what is staged.
commit() {
  GIT_AUTHOR_NAME=${1% <*} GIT_AUTHOR_EMAIL=$(sed 's/.*<\(.*\)>/\1/' <<< "$1") \
  GIT_COMMITTER_NAME=${2% <*} GIT_COMMITTER_EMAIL=$(sed 's/.*<\(.*\)>/\1/' <<< "$2") \
    git commit -q --allow-empty -m "$3"
}
git add -A
commit "$novyadev" "$novyadev" 'The files'
start=$(git rev-parse HEAD)

# Starts a case over: the files as first committed.
again() {
  git reset -q --hard "$start"
  git clean -fdq
}
change() {
  local file
  for file in "$@"; do echo "$file, changed" > "$file"; done
  git add -A
}

scan() {
  status=0
  output=$(bash "$root/scripts/scan-clean.sh" --commit HEAD 2>&1) || status=$?
}
taken() {
  scan
  [ "$status" -eq 0 ] || problem "refused (status $status): $output"
  finish "$1"
  again
}
# refused NAME TEXT: the last commit is refused, saying TEXT.
refused() {
  scan
  [ "$status" -eq 1 ] || problem "status $status, not 1: $output"
  [[ "$output" == *"$2"* ]] || problem "does not say '$2': $output"
  finish "$1"
  again
}
only='changes only'

change "${dependency_files[@]}"
commit "$dependabot" "$github" "$usual"
taken "Dependabot's, as it makes it on GitHub, in every file its updates are made in"
change web/package.json web/package-lock.json
commit "$dependabot" "$novyadev" "$usual"
taken "Dependabot's, committed again by novyadev as its pull request is merged by rebase"

for file in "${other_files[@]}"; do
  change Cargo.lock "$file"
  commit "$dependabot" "$github" "$usual"
  refused "Dependabot's with $file" "$only"
done
change deploy/Dockerfile.new
commit "$dependabot" "$github" "$usual"
refused "Dependabot's with a new file" "$only"
mkdir -p addons/new
change .github/workflows/new.yml addons/new/Cargo.toml
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that adds a workflow" "$only"
git rm -q .github/workflows/ci.yml
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that removes a workflow" "$only"
git mv .github/workflows/ci.yml .github/workflows/other.yml
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that renames a workflow" "$only"
git update-index --chmod=+x deploy/Dockerfile
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that makes a file executable" "$only"
git update-index --cacheinfo "120000,$(printf '../README.md' | git hash-object -w --stdin),web/package.json"
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that makes a file a link" "$only"
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that changes nothing" "$only"
git checkout -q -b side
change Cargo.lock
commit "$dependabot" "$github" "$usual"
git checkout -q main
change web/package.json
commit "$dependabot" "$github" "$usual"
GIT_AUTHOR_NAME=x GIT_AUTHOR_EMAIL=x@example.com GIT_COMMITTER_NAME=x GIT_COMMITTER_EMAIL=x@example.com \
  git merge -q --no-ff --no-commit side > /dev/null 2>&1
commit "$dependabot" "$github" "$usual"
refused "Dependabot's that merges two others" "$only"

# In CI the pull request's author is known too.
change Cargo.lock
commit "$dependabot" "$github" "$usual"
SCAN_PULL_REQUEST_AUTHOR='dependabot[bot]' taken "Dependabot's, in a pull request of its own"
change Cargo.lock
commit "$dependabot" "$github" "$usual"
SCAN_PULL_REQUEST_AUTHOR=ada refused "Dependabot's, in someone else's pull request" \
  "author or committer is not novyadev"
change Cargo.lock
commit "$novyadev" "$novyadev" 'Any change'
SCAN_PULL_REQUEST_AUTHOR='dependabot[bot]' taken "novyadev's, added to Dependabot's pull request"

# The name alone, which anyone can write.
change Cargo.lock
commit "dependabot[bot] <ada@example.com>" "$github" "$usual"
refused "Dependabot's name with another address" "author or committer is not novyadev"
change Cargo.lock
commit "$dependabot" "$someone" "$usual"
refused "Dependabot's committed by someone else" "author or committer is not novyadev"
change Cargo.lock
commit "$novyadev" "$dependabot" "$usual"
refused "Dependabot as the committer only" "author or committer is not novyadev"
change README.md
commit "$dependabot" "$novyadev" "Bump the crates group with 1 update"
refused "Dependabot's name, committed by novyadev, with another file" "$only"

# What the exception does not cover, in one of Dependabot's. The addresses here are in two strings
# too: they stand for real ones, which this file could not have.
echo 'from 192.168.7''.7' > Cargo.lock
git add -A
commit "$dependabot" "$github" "$usual"
refused "an address in the lines Dependabot's adds" "ip not allowed"
for text in 'Thanks to ada@''example.dev' '<support@''github.com>' \
  '[Ada](https://github.com/example/tool/issues/ada@''example.dev)' \
  '[Commits](https://github.com/example/tool/compare/ada@''example.dev...tool@''1.2.4)'; do
  change Cargo.lock
  commit "$dependabot" "$github" "$usual
$text"
  refused "in Dependabot's message: $text" "e-mail not allowed"
done
change Cargo.lock
commit "$dependabot" "$github" "$usual
See 192.168.7"'.7'
refused "an IP address in Dependabot's message" "ip not allowed"
change Cargo.lock
commit "$dependabot" "$github" "$usual
Co-authored-by: Claude <claude@example.com>"
refused "a credit to an assistant in Dependabot's message" "credits a coding assistant"
echo 'secret-name' > "$work/denylist"
change Cargo.lock
commit "$dependabot" "$github" "$usual
Of secret-name"
SCAN_DENYLIST="$work/denylist" refused "a name of the denylist in Dependabot's message" "denylist"

# Everyone else.
change "${dependency_files[@]}" "${other_files[@]}"
git rm -qf deploy/Dockerfile.md
commit "$novyadev" "$novyadev" 'Any change'
taken "novyadev's, whatever it changes"
change Cargo.lock
commit "$novyadev" "$novyadev" "$usual"
refused "an address in novyadev's message" "e-mail not allowed"
change Cargo.lock
commit "$novyadev" "$github" 'A merge on the site'
refused "novyadev's committed by GitHub" "author or committer is not novyadev"
change Cargo.lock
commit "$someone" "$someone" 'A change'
refused "someone else's" "author or committer is not novyadev"
change Cargo.lock
commit "$someone" "$novyadev" 'A change'
refused "someone else's committed by novyadev" "author or committer is not novyadev"

# Dependabot looks where .github/dependabot.yml says: at each lock file, Dockerfile and workflow.
while IFS= read -r file; do
  case "$file" in
    .github/workflows/*) kind=github-actions directory=/ ;;
    *Cargo.lock) kind=cargo directory=/$(dirname "$file") ;;
    *Dockerfile) kind=docker directory=/$(dirname "$file") ;;
    *) kind=npm directory=/$(dirname "$file") ;;
  esac
  directory=${directory%.}
  grep -A 1 -xF "  - package-ecosystem: $kind" "$root/.github/dependabot.yml" \
    | grep -xF "    directory: $directory" > /dev/null \
    || problem "no $kind in $directory, for $file"
done < <(printf '%s\n' "${dependency_files[@]}" | grep -vE '(Cargo\.toml|package\.json)$')
finish ".github/dependabot.yml has every directory with dependencies"

summary
