#!/usr/bin/env bash
# Tests what stands between a release and its announcement: the jobs of .github/workflows/release.yml,
# in which order they are and what each may do, and scripts/verify-release.sh, which runs the commands
# of docs/verifying.md.
#
# Nothing of this repository can be signed outside a release, which alone has the identity for it. So
# the commands run here on what another project has signed in the same way, an image of GoReleaser's
# release 2.20.7: with that project's name in the place of this one's they have to accept it, and with
# anything else, this project's name to begin with, to refuse it. Only the part on the bills of
# materials, which that project does not sign, has a gh played here.
#
# Usage:
#   bash scripts/test-verify-release.sh
#
# Needs gh, signed in or with a token in GH_TOKEN, skopeo and jq.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"

# The workflow: what each job needs, by way of others too, and what it may write.
awk '
  /^ *#/ { next }
  /^jobs:/ { jobs = 1; next }
  !jobs { next }
  /^  [a-z-]+:/ { job = $1; sub(/:$/, "", job); print job, "is"; next }
  /^    needs:/ { sub(/^    needs: */, ""); gsub(/[][,]/, " "); n = split($0, word, " ")
    for (i = 1; i <= n; i++) print job, "needs", word[i] }
  /^      [a-z-]+: *write/ { sub(/:/, "", $1); print job, "writes", $1 }
' "$root/.github/workflows/release.yml" > "$work/jobs"
# waits JOB FOR: whether JOB needs FOR, by way of others too.
waits() {
  local needed
  for needed in $(awk -v job="$1" '$1 == job && $2 == "needs" { print $3 }' "$work/jobs"); do
    if [ "$needed" = "$2" ] || waits "$needed" "$2"; then return 0; fi
  done
  return 1
}
signing=$(awk '$2 == "writes" && ($3 == "id-token" || $3 == "attestations") { print $1 }' "$work/jobs" | sort -u)
[ "$(paste -sd ' ' - <<< "$signing")" = "sign-chart sign-files sign-images" ] \
  || problem "the jobs that may sign are: $signing"
for job in $signing; do
  grep -q "^$job writes id-token$" "$work/jobs" && grep -q "^$job writes attestations$" "$work/jobs" \
    || problem "$job lacks one of the two rights"
  waits verify "$job" || problem "verify does not wait for $job"
done
if grep -lE '^ *(id-token|attestations): *write' "$root"/.github/workflows/*.yml \
  | grep -vE '/(release|docs-site)\.yml$'; then problem "another workflow may sign"; fi
if grep -E '^ *attestations: *write' "$root/.github/workflows/docs-site.yml"; then problem "docs-site.yml may sign"; fi
if grep -hE '^permissions: *write-all|^ *permissions: *write-all' "$root"/.github/workflows/*.yml; then
  problem "a workflow may write everything"
fi
finish "only the jobs of a release that sign may sign"

[ "$(awk '$2 == "writes" && $3 == "contents" { print $1 }' "$work/jobs")" = release ] \
  || problem "the GitHub release is not made by the job release alone"
for job in latest release docs-site; do
  waits "$job" verify || problem "$job does not wait for verify"
done
waits chart sign-images || problem "the chart comes out before the images it runs are signed"
if grep -q "^verify writes" "$work/jobs"; then problem "verify may write"; fi
if grep -E '^    if:.*(always|failure|cancelled) *\(|continue-on-error' "$root/.github/workflows/release.yml"; then
  problem "a job goes on although one before it failed"
fi
finish "a release whose verification fails is not announced, nor the latest"

[ "$(grep -E '^        image: \[' "$root/.github/workflows/release.yml" | tr -d ' ')" \
  = "image:[$(IFS=,; echo "${images[*]}")]" ] || problem "sign-images does not sign ${images[*]}"
finish "every image is signed"

# What GoReleaser signed: its image, whose list of platforms, as a file, has the same digest.
version=2.20.7
image=ghcr.io/goreleaser/goreleaser:v$version
skopeo inspect --raw "docker://$image" > "$work/index"
# The page with that project in the place of this one, and its image in the place of all of ours.
sed -e 's#novyalive/appticket#goreleaser/goreleaser#g' \
  -e "s#ghcr\.io/novyalive/[a-z\$/-]*:\\\$version#ghcr.io/goreleaser/goreleaser:v\$version#g" \
  "$root/docs/verifying.md" > "$work/theirs.md"
# The image is large and is not needed whole: what stands for its copy is its list of platforms, and for
# the chart's file too.
mkdir "$work/bin" "$work/played"
cat > "$work/bin/skopeo" <<'SKOPEO'
#!/usr/bin/env bash
set -euo pipefail
last=${*: -1}
case "$*" in
  "copy --all --preserve-digests docker://"*) cp "$INDEX" "$(sed 's/^oci-archive://' <<< "$last")" ;;
  "inspect --raw oci-archive:"*) cat "${last#oci-archive:}" ;;
  *) echo "skopeo $* is not played here" >&2; exit 1 ;;
esac
SKOPEO
cat > "$work/bin/helm" <<'HELM'
#!/usr/bin/env bash
[ "$1 $2 $3" = "pull oci://ghcr.io/novyalive/charts/hd --version" ] && cp "$INDEX" "hd-$4.tgz"
HELM
chmod +x "$work/bin/skopeo" "$work/bin/helm"
export INDEX="$work/index"

# start CASE GUIDE VERSION FILE SECTION...: verifies, beside the others, a release whose Compose archive is
# FILE.
start() {
  local name=$1 guide=$2 of=$3 file=$4
  shift 4
  mkdir "$work/$name"
  cp "$file" "$work/$name/hd-compose-$of.tar.gz"
  {
    status=0
    PATH="$work/bin:$PATH" GUIDE="$guide" bash "$root/scripts/verify-release.sh" "$of" "$work/$name" "$@" \
      > "$work/$name.output" 2>&1 || status=$?
    echo "$status" > "$work/$name.status"
  } &
}
# ends CASE STATUS TEXT WHAT: closes the case, which ended with STATUS and said TEXT.
ends() {
  local status output
  status=$(cat "$work/$1.status")
  output=$(cat "$work/$1.output")
  [ "$status" -eq "$2" ] || problem "status $status, not $2"
  [[ "$output" == *"$3"* ]] || problem "it does not say '$3'"
  [ -z "$problems" ] || problem "it said: $output"
  finish "$4"
}
start theirs "$work/theirs.md" "$version" "$work/index" "The images" "The chart" "The Compose archive"
start carried "$work/theirs.md" "$version" "$work/index" "Without access to the internet"
start ours "$root/docs/verifying.md" "$version" "$work/index" "The Compose archive"
(cat "$work/index"; echo) > "$work/changed.file"
start changed "$work/theirs.md" "$version" "$work/changed.file" "The Compose archive"
sed 's#/\.github/workflows/release\.yml#/.github/workflows/build.yml#' "$work/theirs.md" > "$work/workflow.md"
start workflow "$work/workflow.md" "$version" "$work/index" "The Compose archive"
start tag "$work/theirs.md" 2.20.6 "$work/index" "The Compose archive"
# The signatures that are downloaded are that project's, and what they have to say is as the page has it.
sed -E "/attestation download|docker:/ { s#novyalive/appticket#goreleaser/goreleaser#; \
  s#ghcr\.io/novyalive/[a-z\$/-]*:\\\$version#ghcr.io/goreleaser/goreleaser:v\$version#g }" \
  "$root/docs/verifying.md" > "$work/foreign.md"
start foreign "$work/foreign.md" "$version" "$work/index" "Without access to the internet"
wait

ends theirs 0 "says that $version is what its release has built" "the page's commands accept what a release has signed"
ends carried 0 "says that $version" "and accept it on a machine without access to the internet"
[ "$(gh attestation verify "$work/index" --repo goreleaser/goreleaser --format json --jq length)" -gt 1 ] \
  || problem "the image of this test has one signature only"
finish "what has more than one signature, as after a run that was started again, is accepted"
ends ours 1 "HTTP 404: Not Found" "what this repository has not signed is refused"
ends changed 1 "HTTP 404: Not Found" "a file that was changed is refused"
ends workflow 1 "verifying with issuer" "what another workflow has signed is refused"
ends tag 1 "expected SourceRepositoryRef to be refs/tags/v2.20.6" "what is signed for another version is refused"
ends foreign 1 "verifying with issuer" "the signature of another repository, carried along, is refused"

# The bills of materials, with a gh that gives what $work/played has as the image's signature.
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
[ "$1" = attestation ] || { echo "gh, played"; exit 0; }
[[ "$*" == *"--source-ref refs/tags/v1.2.3"* ]] || exit 1
case "$*" in
  *"verify oci://"*"--predicate-type https://spdx.dev/Document/v2.3 --format json"*)
    while [ "$1" != --jq ]; do shift; done
    jq -s '[.[] | {verificationResult: {statement: {predicate: .}}}]' "$PLAYED"/* | jq "$2" ;;
  "attestation verify "*.spdx.json" "*) [ -f "$3" ] ;;
  *) exit 1 ;;
esac
GH
chmod +x "$work/bin/gh"
export PLAYED="$work/played"
mkdir "$work/bills"
for image in "${images[@]}"; do
  for architecture in amd64 arm64; do
    name=$image-1.2.3-$architecture
    jq -n --arg name "$name" '{$name, packages: [{name: "libssl3t64", versionInfo: "3.5.4"}]}' \
      > "$work/bills/$name.spdx.json"
    jq -c . "$work/bills/$name.spdx.json" > "$work/played/$name.json"
  done
done
bills() {
  echo 0 > "$work/bills.status"
  PATH="$work/bin:$PATH" bash "$root/scripts/verify-release.sh" 1.2.3 "$work/bills" \
    "The bills of materials" "Searching for a library" > "$work/bills.output" 2>&1 || echo $? > "$work/bills.status"
}
bills
ends bills 0 "hd-zabbix-1.2.3-arm64: libssl3t64 3.5.4" "each bill of materials is the one its image is signed with"
jq -c '.packages = []' "$work/bills/hd-zabbix-1.2.3-arm64.spdx.json" > "$work/played/hd-zabbix-1.2.3-arm64.json"
bills
ends bills 1 "+ diff /dev/fd/" "one that is not is refused"
sed 's/> hd-core-amd64\.json$/> elsewhere.json/' "$root/docs/verifying.md" > "$work/elsewhere.md"
GUIDE="$work/elsewhere.md" bills
ends bills 1 "does not write the bill of materials" "a page whose command the comparison does not know is refused"
rm "$work/played/hd-zabbix-1.2.3-arm64.json"
bills
ends bills 1 "+ diff /dev/fd/" "one that its image is not signed with is refused"

summary
