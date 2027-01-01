#!/usr/bin/env bash
# Checks the jobs of a release, .github/workflows/release.yml and images.yml, which it calls: what each
# may do, in which order they are, and what they hand to each other, so that only the jobs that sign may
# sign, and nothing is announced before it is verified. It reads files only: no network, no account.
#
# The rights are compared with the list below, of every job: one more or one less fails. A change of it
# is for whoever reviews it to see.
#
# Usage:
#   bash scripts/release-jobs.sh
#
# Environment: WORKFLOWS, the directory to read (.github/workflows). Needs bash and a POSIX awk. It
# prints a line per case and exits with 1 when something is not as it should.
# scripts/test-release-jobs.sh tests it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
workflows=${WORKFLOWS:-$root/.github/workflows}
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for name in release images; do
  # Without the comments, which name the same things.
  tr -d '\r' < "$workflows/$name.yml" | grep -vE '^ *#' > "$work/$name.yml"
done

# What each job of a workflow needs, and the rights that the workflow (all) and each job has.
jobs() {
  awk '
    /^[a-z]/ { jobs = /^jobs:/; rights = 0; scope = "all" }
    jobs && /^  [^ ]/ { scope = $1; sub(/:$/, "", scope); rights = 0; print scope, "is"; next }
    /^    [^ ]/ { rights = 0 }
    /^    needs:/ { sub(/^    needs: */, ""); gsub(/[][,]/, " "); n = split($0, word, " ")
      if (!n) print scope, "may", "needs-written-in-another-way"
      for (i = 1; i <= n; i++) print scope, "needs", word[i] }
    /^ *["\047]?permissions/ {
      # A block alone is read: a right for everything, or braces, are not in the list.
      if ($0 ~ /^(    )?permissions:$/) rights = 1; else print scope, "may", $0
      next
    }
    rights && /^ / { gsub(/ /, ""); print scope, "may", $0 }' "$1"
}
jobs "$work/release.yml" > "$work/jobs"

diff - <(awk '$2 == "may"' "$work/jobs") > "$work/rights" <<'RIGHTS' || problem "$(cat "$work/rights")"
all may contents:read
tag-agrees-with-chart may contents:read
release-notes may contents:read
compose-archive may contents:read
build-images may contents:read
images may contents:read
images may packages:write
sign-images may id-token:write
sign-images may attestations:write
sign-images may packages:write
chart may contents:read
chart may packages:write
sign-chart may id-token:write
sign-chart may attestations:write
sign-chart may packages:write
sign-files may id-token:write
sign-files may attestations:write
verify may contents:read
verify may attestations:read
verify may packages:read
latest may contents:read
latest may packages:write
release may contents:write
docs-site may actions:write
RIGHTS
[ "$(jobs "$work/images.yml" | awk '$2 == "may"')" = "all may contents:read" ] \
  || problem "images.yml may do more than read: $(jobs "$work/images.yml" | awk '$2 == "may"')"
finish "each job of a release has the rights it needs, and no other"

# It starts with a version tag and with nothing else, which would sign what is not a release.
[ "$(awk '/^[^ ]/ { mine = /^["\047]?on["\047]?:/ } mine && NF' "$work/release.yml")" \
  = $'on:\n  push:\n    tags: ["v*"]' ] || problem "release.yml is not started by a version tag alone"
# What signs runs these actions alone: no script, and nothing of the repository's. The version is read
# from the tag.
may_use=" actions/download-artifact docker/login-action actions/attest "
for job in sign-images sign-chart sign-files; do
  text=$(awk -v job="  $job:" '/^  [^ ]/ { mine = $0 == job } mine' "$work/release.yml")
  ran=$(grep -E "(^|[ {,\"'])run[\"']?:" <<< "$text" | sed 's/^ *//' || true)
  # shellcheck disable=SC2016 # the workflow's own text
  [ -z "$ran" ] || [ "$ran" = 'run: echo "version=${GITHUB_REF_NAME#v}" >> "$GITHUB_OUTPUT"' ] \
    || problem "$job, which may sign, runs: $ran"
  while IFS= read -r action; do
    [ -z "$action" ] || [[ "$may_use" == *" $action "* ]] || problem "$job, which may sign, uses $action"
  done <<< "$(sed -nE "s/^.*uses[\"']?: *[\"']?([^ @\"'}]*).*$/\1/p" <<< "$text")"
done
for file in "$workflows"/*.yml "$workflows"/*.yaml; do
  [ -f "$file" ] || continue
  case "${file##*/}" in
    release.yml) ;;
    # GitHub's pages are published with an identity of their own.
    docs-site.yml) ! grep -nE '^ *[^#]*(attestations|write-all)' "$file" || problem "docs-site.yml may sign" ;;
    *) ! grep -nE '^ *[^#]*((id-token|attestations)["'\'']?: *["'\'']?write|write-all)' "$file" \
      || problem "${file##*/} may sign" ;;
  esac
done
finish "only a version tag starts a release, what signs runs nothing of the repository's, and no other workflow signs"

# waits JOB FOR: whether JOB needs FOR, by way of others too.
waits() {
  local needed
  for needed in $(awk -v job="$1" '$1 == job && $2 == "needs" { print $3 }' "$work/jobs"); do
    if [ "$needed" = "$2" ] || waits "$needed" "$2"; then return 0; fi
  done
  return 1
}
while read -r job before; do
  waits "$job" "$before" || problem "$job does not wait for $before"
done <<'ORDER'
images build-images
sign-images images
chart sign-images
sign-chart chart
sign-files chart
verify sign-images
verify sign-chart
verify sign-files
latest verify
release verify
docs-site verify
ORDER
if grep -nE '^ *(- )?if:.*(always|failure|cancelled) *\(|continue-on-error' "$work/release.yml" "$work/images.yml"; then
  problem "something goes on although what is before it failed"
fi
finish "nothing is announced, nor the latest, before it is verified"

# has JOB TEXT: whether the job has a line with TEXT.
has() {
  awk -v job="  $1:" '/^  [^ ]/ { mine = $0 == job } mine' "$work/release.yml" | grep -cF -- "$2" > /dev/null \
    || problem "$1 does not have: $2"
}
has sign-images "image: [$(sed 's/ /, /g' <<< "${images[*]}")]"
has sign-images 'subject-digest: ${{ fromJSON(needs.images.outputs.digests)[matrix.image] }}'
has sign-chart 'subject-digest: ${{ needs.chart.outputs.digest }}'
has verify 'IMAGES: ${{ needs.images.outputs.digests }}'
has verify 'CHART: ${{ needs.chart.outputs.digest }}'
has verify '"$RUNNER_TEMP/published"'
has latest 'DIGESTS: ${{ needs.images.outputs.digests }}'
has latest '--latest "${GITHUB_REF_NAME#v}" "$DIGESTS"'
finish "every image is signed, and what is verified and announced is what was published, by its digest"

# What a release signs is built in it: what reads a cache that other runs write does so only when it is
# asked to, and a release does not ask.
! grep -nE 'actions/cache|type=gha|[^-]cache:|cache-(from|to|image|binary):' "$work/release.yml" \
  || problem "release.yml reads a cache"
[ "$(grep -A4 '^      cache:$' "$work/images.yml" | grep 'default:')" = "        default: false" ] \
  || problem "images.yml reads the caches unless it is asked not to"
# Every line that names a cache, and every one that cache-from is given, is one of these.
other=$(awk '
  {
    match($0, /^ */)
    given = given && RLENGTH > indent
    known = $0 ~ /^ +\$\{\{ inputs\.cache && \047type=gha,scope=[a-z0-9-]+\047 \|\| \047\047 \}\}$/
    if (given ? !known : tolower($0) ~ /cache|type=gha/ &&
      $0 !~ /^      cache:$/ && $0 !~ /^          cache-(image|binary): \$\{\{ inputs\.cache \}\}$/ &&
      $0 !~ /^          cache-from: \|$/) print
    if ($0 ~ /^ +cache-from: \|$/) { given = 1; indent = RLENGTH }
  }' "$work/images.yml")
[ -z "$other" ] || problem "images.yml reads a cache in a release: $other"
# The actions that have a cache of their own, used unless they are told not to.
# shellcheck disable=SC2016 # the workflow's own text
for action in docker/setup-qemu-action=cache-image docker/setup-buildx-action=cache-binary; do
  [ "$(grep -c "uses: ${action%=*}@" "$work/images.yml")" \
    = "$(grep -cF "          ${action#*=}: \${{ inputs.cache }}" "$work/images.yml")" ] \
    || problem "images.yml does not say, for ${action%=*}, ${action#*=}: \${{ inputs.cache }}"
done
if grep -nE 'uses: actions/setup-' "$work/images.yml"; then problem "images.yml has an action that may have a cache"; fi
finish "a release builds from the source, without the caches of other runs"

summary
