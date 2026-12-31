#!/usr/bin/env bash
# Keeps the repository free of data that does not belong in it.
#
# Three checks on data, on contents and on paths:
#   1. denylist: extended regexes, one per line, case-insensitive, read from the file named by
#      $SCAN_DENYLIST or, if unset, by `git config scan.denylist`. The list is private and is
#      never committed. If neither is set, or the file is missing, the scan FAILS; the value
#      `none` skips only this check on purpose (CI, contributors without the list).
#   2. IPv4 addresses: only documentation ranges (RFC 5737), loopback, masks and the base
#      address of the private and special ranges are allowed.
#   3. e-mail addresses: only reserved domains (RFC 2606/6761) and GitHub noreply.
#
# And two on commits (AGENTS.md, Commits): novyadev is the author and the committer, and no
# message credits a coding assistant. The one exception is Dependabot, the author of the updates it
# proposes on GitHub: its commits are taken when they change nothing but the files those updates are
# made in, and their message may have its signature and the links that compare two versions of a
# package, name@1.2.3 and name@1.2.4, which read as addresses. Everything else is checked in them as
# in the others. For a commit of a pull request, CI gives the pull request's author in
# SCAN_PULL_REQUEST_AUTHOR, and the exception holds only when that is Dependabot too.
# scripts/test-scan-clean.sh tests it.
#
# Usage:
#   scripts/scan-clean.sh                 tracked and untracked, not ignored, files
#   scripts/scan-clean.sh --staged        the staged version of the changed files (pre-commit)
#   scripts/scan-clean.sh --message FILE  a commit message (commit-msg)
#   scripts/scan-clean.sh --commit SHA    a commit: message, added lines, paths, author (pre-push)
#   scripts/scan-clean.sh --text STRING   a single string, e.g. a branch or tag name (pre-push)
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

mode=tree
arg=
case "${1:-}" in
  --staged) mode=staged ;;
  --message|--commit|--text) mode=${1#--}; arg=${2:?$1 needs a value} ;;
  '') ;;
  *) echo "scan-clean: unknown option $1" >&2; exit 2 ;;
esac

denylist=${SCAN_DENYLIST:-$(git config --get scan.denylist || true)}
if [ -z "$denylist" ]; then
  echo "scan-clean: no denylist configured" >&2
  echo "scan-clean: run 'git config scan.denylist <path>' or set SCAN_DENYLIST (or 'none' to skip that check)" >&2
  exit 2
fi
patterns=
tmp=$(mktemp)
trap 'rm -f "$tmp" ${patterns:+"$patterns"}' EXIT
if [ "$denylist" != none ]; then
  if [ ! -f "$denylist" ]; then
    echo "scan-clean: denylist not found at $denylist" >&2
    exit 2
  fi
  patterns=$(mktemp)
  grep -vE '^[[:space:]]*(#|$)' "$denylist" > "$patterns" || true
  if [ ! -s "$patterns" ]; then
    echo "scan-clean: denylist $denylist has no patterns" >&2
    exit 2
  fi
fi

ip_re='\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'
ip_ok='^(0\.0\.0\.0|127\.[0-9.]+|255\.[0-9.]+|192\.0\.2\.[0-9]+|198\.51\.100\.[0-9]+|203\.0\.113\.[0-9]+|10\.0\.0\.0|172\.16\.0\.0|192\.168\.0\.0|169\.254\.0\.0|100\.64\.0\.0|224\.0\.0\.0|240\.0\.0\.0)$'
mail_re='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
mail_ok='@([A-Za-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost|users\.noreply\.github\.com)$'

# Who commits: novyadev. The commits of the releases up to 0.14.0 are Novya Live's.
author_ok='375375036+novyadev@users.noreply.github.com'
past_author_ok='novyalive@users.noreply.github.com'
# The exception: Dependabot's address, the only other committer its commits can have, GitHub, which
# makes them (in two strings, so that this scan does not take it for an address that does not
# belong here), and all they may do, as git diff-tree prints it: change regular files that are
# there already, which stay regular files, among the manifests and lock files, the Dockerfile and
# the workflows.
dependabot='49699333+dependabot[bot]@users.noreply.github.com'
github='noreply@''github.com'
pull_request_author=${SCAN_PULL_REQUEST_AUTHOR-dependabot[bot]}
update_re=$'^:100644 100644 [0-9a-f]+ [0-9a-f]+ M\t(Cargo\\.(toml|lock)|(core|sdk/rust|addons/[^/]+)/Cargo\\.toml|(web|web/api-types|site)/package(-lock)?\\.json|deploy/Dockerfile|\\.github/workflows/[^/]+\\.ya?ml)$'
# What its message may have that reads as an address: its signature, which is left out of the check,
# and a link that compares two versions of a package, which is checked without the at sign before
# each version.
signature='Signed-off-by: dependabot[bot] <support@''github.com>'
version_re='([A-Za-z0-9_./@-]*)@(v?[0-9]+(\.[0-9]+)*)'
compare_re="(\(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/compare/)$version_re\.\.\.$version_re\)"
# A line that credits a coding assistant: a trailer such as Co-Authored-By, or its signature.
credit_re='^[[:space:]]*[a-z-]+-by:.*(claude|anthropic)|generated (with|by).*claude'

found=0
report() { echo "$1: $2" >&2; found=1; }

# Reports every violation in the file $2, labelled with $1. Runs in this shell (nothing is
# piped into it), so that report() can set $found.
check_file() {
  local label=$1 file=$2 hits
  if [ -n "$patterns" ]; then
    hits=$(grep -niE -f "$patterns" "$file" || true)
    [ -n "$hits" ] && while IFS= read -r line; do report "$label" "denylist: $line"; done <<< "$hits"
  fi
  hits=$( (grep -noE "$ip_re" "$file" || true) | while IFS=: read -r n ip; do
    grep -qE "$ip_ok" <<< "$ip" || echo "$n:$ip"
  done)
  [ -n "$hits" ] && while IFS= read -r line; do report "$label" "ip not allowed: $line"; done <<< "$hits"
  hits=$( (grep -noE "$mail_re" "$file" || true) | while IFS= read -r m; do
    grep -qiE "$mail_ok" <<< "${m#*:}" || echo "$m"
  done)
  [ -n "$hits" ] && while IFS= read -r line; do report "$label" "e-mail not allowed: $line"; done <<< "$hits"
  return 0
}

# Reports every line of the message in the file $2 that credits a coding assistant.
check_credit() {
  local hits
  hits=$(grep -niE "$credit_re" "$2" || true)
  [ -n "$hits" ] && while IFS= read -r line; do report "$1" "credits a coding assistant: $line"; done <<< "$hits"
  return 0
}

# Checks the file $2 unless it is binary; labelled with $1.
check_text_file() {
  grep -qI . "$2" || return 0
  check_file "$1" "$2"
}

# Reports what the commit $1, one of Dependabot's, does beyond changing the files of its updates.
check_update() {
  local changes other
  changes=$(git_q diff-tree --root --no-commit-id --no-renames -r "$1")
  # Of a merge git prints no changes: it is refused with the commits that make none.
  if [ -z "$changes" ]; then
    report "commit $1" "one of Dependabot's changes only dependency files, and this one is a merge or empty"
    return 0
  fi
  other=$(grep -vE "$update_re" <<< "$changes" || true)
  [ -n "$other" ] && while IFS= read -r line; do
    report "commit $1" "one of Dependabot's changes only dependency files, Dockerfiles and workflows: $line"
  done <<< "$other"
  return 0
}

git_q() { git -c core.quotepath=off "$@"; }

case "$mode" in
  message)
    grep -v '^#' "$arg" > "$tmp" || true
    check_file "commit message" "$tmp"
    check_credit "commit message" "$tmp"
    ;;
  text)
    printf '%s\n' "$arg" > "$tmp"
    check_file "name" "$tmp"
    ;;
  commit)
    c=$(git rev-parse --verify "$arg^{commit}")
    author=$(git log -1 --format=%ae "$c")
    committer=$(git log -1 --format=%ce "$c")
    update=
    if [ "$author" = "$dependabot" ] && [ "$pull_request_author" = 'dependabot[bot]' ]; then
      case "$committer" in "$author_ok"|"$github") update=yes ;; esac
    fi
    git log -1 --format=%B "$c" > "$tmp"
    if [ -n "$update" ]; then
      message=$({ grep -vxF "$signature" "$tmp" || true; } | sed -E "s#$compare_re#\1\2 \3 \5 \6)#g")
      printf '%s\n' "$message" > "$tmp"
    fi
    check_file "commit $c message" "$tmp"
    check_credit "commit $c message" "$tmp"
    git_q diff-tree --root --no-commit-id --name-only -r "$c" > "$tmp"
    check_file "commit $c paths" "$tmp"
    # Added lines only: what this commit puts into history. The diff's leading plus sign is removed,
    # so that it does not join the text after it: a line that starts with an at sign followed by a
    # file name would otherwise read as an e-mail address.
    git_q diff-tree --root --no-commit-id -p -U0 --no-color --no-renames -r "$c" \
      | { grep -E '^\+' || true; } | { grep -vE '^\+\+\+ ' || true; } | sed 's/^+//' > "$tmp"
    check_file "commit $c content" "$tmp"
    if [ -n "$update" ]; then
      check_update "$c"
    else
      for who in "$author" "$committer"; do
        case "$who" in
          "$author_ok"|"$past_author_ok") ;;
          *) report "commit $c" "author or committer is not novyadev ($author_ok): $who" ;;
        esac
      done
    fi
    ;;
  tree|staged)
    if [ "$mode" = staged ]; then
      for ident in GIT_AUTHOR_IDENT GIT_COMMITTER_IDENT; do
        who=$(git var "$ident" | sed 's/^.*<\(.*\)>.*$/\1/')
        [ "$who" = "$author_ok" ] || report "$ident" "is not novyadev ($author_ok): $who"
      done
      files=$(git_q diff --cached --name-only --diff-filter=ACMR)
    else
      files=$(git_q ls-files --cached --others --exclude-standard --deduplicate)
    fi
    printf '%s\n' "$files" > "$tmp"
    check_file "file names" "$tmp"
    while IFS= read -r f; do
      [ -z "$f" ] && continue
      if [ "$mode" = staged ]; then
        git show ":$f" > "$tmp"
        check_text_file "$f" "$tmp"
      elif [ -f "$f" ] && [ -r "$f" ]; then
        check_text_file "$f" "$f"
      else
        report "$f" "listed by git but not readable (deleted? stage the deletion)"
      fi
    done <<< "$files"
    ;;
esac

if [ "$found" -ne 0 ]; then
  echo "scan-clean: FAILED" >&2
  exit 1
fi
echo "scan-clean: ok ($mode)"
