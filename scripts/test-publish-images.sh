#!/usr/bin/env bash
# Tests scripts/publish-images.sh, which a release runs, against a throwaway registry, with the
# images that .github/workflows/images.yml built; then scripts/scan-release.sh, which runs every
# week, on what it published; and that a release publishes nothing before the images are scanned.
#
# Usage:
#   bash scripts/test-publish-images.sh REGISTRY DIRECTORY
#
# REGISTRY is a registry over HTTP that holds none of the images, such as the one started with
#   docker run -d -p 127.0.0.1:25468:5000 docker.io/library/registry:3.0.0
# and DIRECTORY has the four archives, hd-core.tar and so on. Needs what the two scripts and
# scripts/vulnerable-image.sh need, but not gh, which is played here.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
registry=${1:?usage: test-publish-images.sh REGISTRY DIRECTORY}
built=$(cd "${2:?usage: test-publish-images.sh REGISTRY DIRECTORY}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
publish() {
  bash "$root/scripts/publish-images.sh" --plain-http "$@"
}
# digest_of IMAGE: the digest of an image in the registry, nothing when it is not there.
digest_of() {
  skopeo inspect --raw --tls-verify=false "docker://$registry/$1" > "$work/index" 2> /dev/null || return 0
  sha256sum "$work/index" | cut -d ' ' -f 1
}
# refused DIRECTORY TEXT: the images of DIRECTORY are refused, saying TEXT, and none is published.
refused() {
  local status=0 output image
  output=$(publish 1.2.3 "$1" "$registry" 2>&1) || status=$?
  [ "$status" -eq 1 ] || fail "status $status, not 1: $output"
  [[ "$output" == *"$2"* ]] || fail "does not say '$2': $output"
  for image in "${images[@]}"; do
    [ -z "$(digest_of "$image:1.2.3")" ] || fail "refused, but $image was published"
  done
}

# 1. The four images are those of the Dockerfile, and each is built and scanned by images.yml.
named=$(sed -n 's/^LABEL org\.opencontainers\.image\.title="\(.*\)" \\$/\1/p' "$root/deploy/Dockerfile" | sort)
[ "$named" = "$(printf '%s\n' "${images[@]}" | sort)" ] \
  || fail "scripts/images.sh does not name the images of deploy/Dockerfile: $named"
# Without the comments, which name the same scripts.
workflow=$(grep -vE '^ *#' "$root/.github/workflows/images.yml")
release=$(grep -vE '^ *#' "$root/.github/workflows/release.yml")
for image in "${images[@]}"; do
  [[ "$workflow" == *"dest=\${{ runner.temp }}/images/$image.tar"* ]] || fail "images.yml does not build $image"
done
archives=$(printf ' %s.tar' "${images[@]}")
[[ "$workflow" == *"scripts/scan-images.sh\" \"\${options[@]}\" \\"$'\n'"           $archives"$'\n'* ]] \
  || fail "images.yml does not scan$archives"
# shellcheck disable=SC2016 # the workflow's own text
[[ "${workflow%%uses: actions/upload-artifact@*}" == *'bash "$GITHUB_WORKSPACE/scripts/scan-images.sh"'* ]] \
  || fail "images.yml hands over the images before it scans them"
echo "ok 1 - the four images are built, scanned and only then handed over"

# 2. In release.yml each job that may write waits, by way of those it needs, for that workflow.
needed=$(awk '
  /^permissions:/ { top = 1; next }
  /^[a-z]/ { top = 0 }
  top && /: *write/ { print "every job may write"; exit }
  /^jobs:/ { jobs = 1; next }
  !jobs || /^ *#/ { next }
  /^  [a-z-]+:/ { job = $1; sub(/:$/, "", job); all[job] = 1; next }
  /^    needs:/ { sub(/^    needs: */, ""); gsub(/[][,]/, " "); needs[job] = $0 }
  /^      [a-z-]+: *write/ { writes[job] = 1 }
  /^    uses: \.\/\.github\/workflows\/images\.yml/ { safe[job] = 1 }
  /^    if:.*(always|failure|cancelled) *\(/ { print job " runs also when what it needs failed" }
  END {
    do {
      changed = 0
      for (job in all) {
        words = split(needs[job], word, " ")
        for (i = 1; i <= words; i++) if (!(job in safe) && word[i] in safe) { safe[job] = 1; changed = 1 }
      }
    } while (changed)
    for (job in writes) { count++; if (!(job in safe)) print job " does not wait for the scan" }
    if (count < 3) print "the images, the chart and the release are not three jobs that write"
  }' "$root/.github/workflows/release.yml")
[ -z "$needed" ] || fail "release.yml: $needed"
[[ "$release" != *show-only* ]] || fail "release.yml says show-only: its scan would stop nothing"
[ "$(grep -A4 '^      show-only:$' <<< "$workflow" | grep 'default:')" = "        default: false" ] \
  || fail "images.yml does not stop unless it is asked to only show"
if grep 'continue-on-error' <<< "$workflow$release"; then fail "a step that fails does not stop the release"; fi
echo "ok 2 - in a release, nothing is published before the scan has passed"

# 3. What is not whole is refused before anything is published.
mkdir "$work/images"
for image in "${images[@]}"; do ln -s "$built/$image.tar" "$work/images/$image.tar"; done
last=${images[-1]}
rm "$work/images/$last.tar"
refused "$work/images" "there is no $work/images/$last.tar: nothing is published"
skopeo copy --quiet --override-os linux --override-arch amd64 "oci-archive:$built/$last.tar" \
  "oci-archive:$work/images/$last.tar"
refused "$work/images" "$last.tar lacks linux/amd64: nothing is published"
echo "not an image" > "$work/images/$last.tar"
refused "$work/images" "$last.tar cannot be read: nothing is published"
echo "ok 3 - a missing archive, one without a platform and one that is no image publish nothing"

# 4. A pre-release has its version and is not the latest; what is published is what was built.
publish 1.2.4-rc.1 "$built" "$registry" > /dev/null
for image in "${images[@]}"; do
  digest=$(skopeo inspect --raw "oci-archive:$built/$image.tar" | sha256sum | cut -d ' ' -f 1)
  [ "$(digest_of "$image:1.2.4-rc.1")" = "$digest" ] || fail "$image is not the one that was built"
  [ -z "$(digest_of "$image:latest")" ] || fail "a pre-release is the latest $image"
done
echo "ok 4 - a pre-release, with the digests of what was built and scanned"

# 5. A final version becomes the latest only when it is asked for, after what it publishes is verified;
# a pre-release does not, nor a version that is not whole or is not the one that was verified. The jobs
# that sign get each digest.
GITHUB_OUTPUT="$work/output" publish 1.2.4 "$built" "$registry" > /dev/null
for image in "${images[@]}"; do
  [ "$(digest_of "$image:1.2.4")" = "$(digest_of "$image:1.2.4-rc.1")" ] || fail "$image:1.2.4 is another image"
  [ -z "$(digest_of "$image:latest")" ] || fail "$image:1.2.4 is the latest before it is verified"
  [ "$(sed -n 's/^digests=//p' "$work/output" | jq -r --arg image "$image" '.[$image]')" \
    = "sha256:$(digest_of "$image:1.2.4")" ] || fail "the digest of $image is not given: $(cat "$work/output")"
done
digests=$(sed -n 's/^digests=//p' "$work/output")
# latest VERSION DIGESTS: moves latest.
latest() {
  bash "$root/scripts/publish-images.sh" --latest --plain-http "$@" "$registry" 2>&1
}
latest 1.2.4-rc.1 "$digests" > /dev/null
skopeo copy --quiet --all --dest-tls-verify=false "oci-archive:$built/${images[0]}.tar" \
  "docker://$registry/${images[0]}:1.2.3"
if output=$(latest 1.2.3 "$digests"); then fail "a version that is not whole is the latest: $output"; fi
# The last image's tag has moved since it was published, or its digest is not known.
other=$(jq -c --arg image "${images[-1]}" --arg digest "sha256:$(sha256sum "$work/output" | cut -d ' ' -f 1)" \
  '.[$image] = $digest' <<< "$digests")
if output=$(latest 1.2.4 "$other") || [[ "$output" != *"${images[-1]}:1.2.4 is sha256:"*"latest stays as it is"* ]]; then
  fail "a version that is another image than the one that was verified: $output"
fi
if output=$(latest 1.2.4 "$(jq -c --arg image "${images[-1]}" 'del(.[$image])' <<< "$digests")") \
  || [[ "$output" != *"the digest of ${images[-1]} is not given"* ]]; then
  fail "a version whose digests are not all known: $output"
fi
for image in "${images[@]}"; do
  [ -z "$(digest_of "$image:latest")" ] || fail "a version that is not to be the latest is the latest $image"
done
latest 1.2.4 "$digests" > /dev/null
for image in "${images[@]}"; do
  [ "$(digest_of "$image:latest")" = "$(digest_of "$image:1.2.4")" ] || fail "$image:1.2.4 is not the latest"
done
echo "ok 5 - a final version, which is the latest once it is asked for"

# 6. What is published does not change: other images under the same version are refused, also when only
# the last one differs, and the same ones go through again, as when a run that stopped goes on.
bash "$root/scripts/vulnerable-image.sh" "$work/vulnerable.tar"
mkdir "$work/vulnerable" "$work/other"
for image in "${images[@]}"; do
  ln -s "$work/vulnerable.tar" "$work/vulnerable/$image.tar"
  ln -s "$built/$image.tar" "$work/other/$image.tar"
done
ln -sf "$work/vulnerable.tar" "$work/other/$last.tar"
for directory in "$work/vulnerable" "$work/other"; do
  status=0
  output=$(publish 1.2.4 "$directory" "$registry" 2>&1) || status=$?
  if [ "$status" -ne 1 ] || [[ "$output" != *"is there already and is another image"*"--failed"* ]]; then
    fail "another image under a version that is there, status $status: $output"
  fi
  for image in "${images[@]}"; do
    [ "$(digest_of "$image:1.2.4")" = "$(digest_of "$image:1.2.4-rc.1")" ] || fail "$image:1.2.4 has changed"
  done
done
publish 1.2.4 "$built" "$registry" > /dev/null || fail "the same images do not go through again"
status=0
output=$(publish 1.2.4 "$built" 127.0.0.1:9 2>&1) || status=$?
[ "$status" -eq 1 ] && [[ "$output" == *"does not say whether it has"* ]] \
  || fail "a registry that does not answer, status $status: $output"
# One that denies access does not say that the image is not there.
mkdir "$work/denied"
cat > "$work/denied/skopeo" <<SKOPEO
#!/usr/bin/env bash
case "\$*" in
  "inspect "*docker://*) echo "reading manifest: denied: permission_denied" >&2; exit 1 ;;
  "copy "*docker://*) echo "copied" ;;
  *) exec "$(command -v skopeo)" "\$@" ;;
esac
SKOPEO
chmod +x "$work/denied/skopeo"
status=0
output=$(PATH="$work/denied:$PATH" publish 1.2.6 "$built" "$registry" 2>&1) || status=$?
if [ "$status" -ne 1 ] || [[ "$output" != *"does not say whether it has"*denied* ]]; then
  fail "a registry that denies access, status $status: $output"
fi
echo "ok 6 - a version that is there does not change, and a run that stopped goes on"

# 7. The weekly scan asks GitHub for the latest release, scans its four images for both platforms and
# fails with the list: the latest here is one whose images have a known vulnerability.
publish 1.2.5 "$work/vulnerable" "$registry" > /dev/null
mkdir "$work/bin"
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
[ "$1 $2 $5 $6" = "release view --json tagName" ] && printf '%s\n' "$LATEST"
GH
chmod +x "$work/bin/gh"
echo '[]' > "$work/exceptions.json"
# weekly TAG: the weekly scan when the latest release is TAG, with its output.
weekly() {
  status=0
  output=$(env -u GITHUB_ACTIONS PATH="$work/bin:$PATH" LATEST="$1" REGISTRY="$registry" \
    EXCEPTIONS="$work/exceptions.json" bash "$root/scripts/scan-release.sh" --plain-http 2>&1) || status=$?
  [ "$status" -eq 1 ] || fail "status $status, not 1: $output"
}
weekly v1.2.5
for image in "${images[@]}"; do
  for platform in linux/amd64 linux/arm64; do
    [[ "$output" == *"scanned $registry/$image:1.2.5 for $platform"* ]] || fail "$image, $platform: $output"
  done
  [[ "${output##*minimist 0.0.8, fixed in}" == *"$image (amd64, arm64)"* ]] \
    || fail "$image is not in the list: $output"
done
[[ "$output" == *"critical "*"GHSA-xvch-5gv4-984h"*"These stop the release"* ]] || fail "$output"
weekly ""
[[ "$output" == *"nothing has been scanned"* ]] || fail "$output"
echo "ok 7 - the weekly scan finds the latest release by itself and fails with the list"

echo "all cases passed"
