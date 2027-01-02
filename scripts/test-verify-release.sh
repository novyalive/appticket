#!/usr/bin/env bash
# Tests scripts/verify-release.sh, which runs the commands of docs/verifying.md on a release before it
# is announced.
#
# Nothing of this repository can be signed outside a release, which alone has the identity for it. So
# the commands run here on what other projects have signed in the same way: with their names in the place
# of this one's they have to accept it, and with anything else, this project's name to begin with, to
# refuse it. What is real and what is played:
# - the signatures on GitHub, with and without access to the internet: an image of GoReleaser's release
#   2.20.7, which stands for each of our images and, as a file, for the chart and the Compose archive. The
#   copy of the image and the chart's download are played, and so is what the version names in the registry;
# - the signatures in the registry, and a bill of materials in the signature of an image: an image of
#   Fission's release 1.27.0, whose signatures have both, with nothing played;
# - the comparison of the bills of materials with the files that a release attaches, for each image and
#   platform: a gh played here gives the signatures. Theirs have one bill each, attached to nothing.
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
  # What the version names in the registry.
  "inspect --raw docker://ghcr.io/"*) cat "${TAGGED:-$INDEX}" ;;
  *) echo "skopeo $* is not played here" >&2; exit 1 ;;
esac
SKOPEO
cat > "$work/bin/helm" <<'HELM'
#!/usr/bin/env bash
[ "$1 $2 $3" = "pull oci://ghcr.io/novyalive/charts/hd --version" ] && cp "$INDEX" "hd-$4.tgz"
HELM
chmod +x "$work/bin/skopeo" "$work/bin/helm"
export INDEX="$work/index"
echo "${image%:*}@sha256:$(sha256sum "$work/index" | cut -d ' ' -f 1)" > "$work/published"

# start CASE GUIDE VERSION FILE SECTION...: verifies, beside the others, a release whose Compose archive is
# FILE. Each case has a cache of its own, here and below: gh keeps there the roots that it trusts, and two that
# write them at the same time can fail.
start() {
  local name=$1 guide=$2 of=$3 file=$4
  shift 4
  mkdir "$work/$name"
  cp "$file" "$work/$name/hd-compose-$of.tar.gz"
  {
    status=0
    XDG_CACHE_HOME="$work/$name.cache" PATH="$work/bin:$PATH" GUIDE="$guide" \
      bash "$root/scripts/verify-release.sh" "$of" "$work/$name" "$work/published" "$@" \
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
TAGGED="$work/changed.file" start moved "$work/theirs.md" "$version" "$work/index" "The Compose archive"
# What is signed in the registry and with a bill of materials: an image of Fission's.
fission=ghcr.io/fission/fission-bundle:v1.27.0
skopeo inspect --raw "docker://$fission" > "$work/fission.index"
echo "${fission%:*}@sha256:$(sha256sum "$work/fission.index" | cut -d ' ' -f 1)" > "$work/fission.published"
sed -e 's#novyalive/appticket#fission/fission#g' -e 's#/release\.yml#/release.yaml#g' \
  -e "s#ghcr\.io/novyalive/[a-z\$/-]*:\\\$version#${fission%:*}:v\$version#g" \
  "$root/docs/verifying.md" > "$work/fission.md"
mkdir "$work/fission"
touch "$work/fission/none"
registry() {
  TAGGED="$work/fission.index" XDG_CACHE_HOME="$work/$2.cache" PATH="$work/bin:$PATH" GUIDE="$1" \
    bash "$root/scripts/verify-release.sh" 1.27.0 \
    "$work/fission" "$work/fission.published" "The signatures in the registry" > "$work/$2.output" 2>&1 \
    && echo 0 > "$work/$2.status" || echo $? > "$work/$2.status"
}
registry "$work/fission.md" registry &
# GoReleaser's are on GitHub only.
start github "$work/theirs.md" "$version" "$work/index" "The signatures in the registry"
# The command that writes the bill of materials, as the page has it after what it begins with.
block() {
  awk -v has="$1" '
    { sub(/\r$/, "") }
    /^```sh$/ { inside = 1; text = ""; next }
    /^```$/ && inside { if (index(text, has)) { printf "%s", text; n++ }; inside = 0; next }
    inside { text = text $0 "\n" }
    END { exit n != 1 }' "$work/fission.md"
}
# bill NAME DIRECTORY: runs it for the bill of materials called NAME; theirs is called ".".
bill() {
  mkdir "$work/$2"
  {
    echo 'set -euo pipefail'
    block 'signed() {' | sed 's/^version=.*/version=1.27.0/'
    block '> hd-core-amd64.json' | sed "s#hd-core-\$version-amd64#$1#"
  } > "$work/$2.sh"
  (cd "$work/$2" && XDG_CACHE_HOME="$work/$2.cache" bash "$work/$2.sh") > "$work/$2.output" 2>&1 \
    && echo 0 > "$work/$2.status" \
    || echo $? > "$work/$2.status"
}
bill . their-bill &
bill another no-bill &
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
ends moved 1 "and not sha256:" "a version that is another image in the registry than the one published is refused"
ends registry 0 "says that 1.27.0 is what its release has built" "the signatures in the registry are accepted"
ends github 1 "no attestations found" "what is signed on GitHub and not in the registry is refused there"
jq -e '.spdxVersion == "SPDX-2.3" and (.packages | length > 100)' "$work/their-bill/hd-core-amd64.json" > /dev/null \
  || problem "what it writes is not a bill of materials"
ends their-bill 0 "" "the page's command writes the bill of materials that an image is signed with"
ends no-bill 1 "not signed" "and fails when the image is not signed with that one"

# The bills of materials, with a gh that gives what $work/played has as the image's signature.
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
[ "$1" = attestation ] || { echo "gh, played"; exit 0; }
[[ "$*" == *"--source-ref refs/tags/v1.2.3"* ]] || exit 1
case "$*" in
  *"verify oci://"*"--predicate-type https://spdx.dev/Document/v2.3 --format json"*)
    while [ "$1" != --jq ]; do shift; done
    jq -s '[.[] | {verificationResult: {statement: {predicate: .}}}]' "$PLAYED"/* | jq "$2" ;;
  "attestation verify oci://ghcr.io/goreleaser/goreleaser@"*) ;;
  "attestation verify "*.spdx.json" "*) [ -f "$3" ] ;;
  *) exit 1 ;;
esac
GH
chmod +x "$work/bin/gh"
export PLAYED="$work/played"
mkdir "$work/bills"
for image in "${images[@]}"; do
  for architecture in "${architectures[@]}"; do
    name=$image-1.2.3-$architecture
    jq -n --arg name "$name" '{$name, packages: [{name: "libssl3t64", versionInfo: "3.5.4"}]}' \
      > "$work/bills/$name.spdx.json"
    jq -c . "$work/bills/$name.spdx.json" > "$work/played/$name.json"
  done
done
bills() {
  echo 0 > "$work/bills.status"
  PATH="$work/bin:$PATH" bash "$root/scripts/verify-release.sh" 1.2.3 "$work/bills" "$work/published" \
    "The bills of materials" "Searching for a library" > "$work/bills.output" 2>&1 || echo $? > "$work/bills.status"
}
bills
ends bills 0 "hd-zabbix-1.2.3-arm64: libssl3t64 3.5.4" "each bill of materials is the one its image is signed with"
jq -c '.packages = []' "$work/bills/hd-zabbix-1.2.3-arm64.spdx.json" > "$work/played/hd-zabbix-1.2.3-arm64.json"
bills
ends bills 1 "+ diff signed.json attached.json" "one that is not is refused"
sed 's/> hd-core-amd64\.json$/> elsewhere.json/' "$root/docs/verifying.md" > "$work/elsewhere.md"
GUIDE="$work/elsewhere.md" bills
ends bills 1 "does not write the bill of materials" "a page whose command the comparison does not know is refused"
rm "$work/played/hd-zabbix-1.2.3-arm64.json"
bills
ends bills 1 "not signed" "one that its image is not signed with is refused"
# As it would be if the page's command wrote nothing and succeeded: the file that is attached is empty too.
sed 's# // error(\\"not signed\\")# // empty#' "$root/docs/verifying.md" > "$work/silent.md"
if cmp -s "$work/silent.md" "$root/docs/verifying.md"; then problem "the page's command is another"; fi
: > "$work/bills/hd-zabbix-1.2.3-arm64.spdx.json"
GUIDE="$work/silent.md" bills
ends bills 1 "+ jq -eS . hd-zabbix-arm64.json" "two that are empty are not taken for the same"

# What was published has to be said, for each image and the chart.
echo 0 > "$work/whole.status"
bash "$root/scripts/verify-release.sh" 1.2.3 "$work/bills" "$work/published" > "$work/whole.output" 2>&1 \
  || echo $? > "$work/whole.status"
ends whole 1 "the digest with which hd-core was published is not given" "a release that does not say what it published is refused"

summary
