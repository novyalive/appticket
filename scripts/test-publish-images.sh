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
# and DIRECTORY has the four archives, hd-core.tar and so on. Needs what the two scripts need, but
# not gh, which is played here.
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
workflow=$(cat "$root/.github/workflows/images.yml")
for image in "${images[@]}"; do
  [[ "$workflow" == *"dest=\${{ runner.temp }}/images/$image.tar"* ]] || fail "images.yml does not build $image"
done
archives=$(printf ' %s.tar' "${images[@]}")
[[ "$workflow" == *"scripts/scan-images.sh\" \"\${options[@]}\" \\"$'\n'"           $archives"$'\n'* ]] \
  || fail "images.yml does not scan$archives"
[[ "${workflow%%uses: actions/upload-artifact@*}" == *scripts/scan-images.sh* ]] \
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

# 5. A final version is the latest too.
publish 1.2.4 "$built" "$registry" > /dev/null
for image in "${images[@]}"; do
  [ "$(digest_of "$image:1.2.4")" = "$(digest_of "$image:1.2.4-rc.1")" ] || fail "$image:1.2.4 is another image"
  [ "$(digest_of "$image:latest")" = "$(digest_of "$image:1.2.4")" ] || fail "$image:1.2.4 is not the latest"
done
echo "ok 5 - a final version, which is the latest"

# 6. The weekly scan asks GitHub for the latest release, scans its four images for both platforms
# with the release's rules and fails when something stops them: here an exception that nothing needs,
# since what the images have today is not for a test to say.
mkdir "$work/bin"
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
[ "$1 $2 $5 $6" = "release view --json tagName" ] && printf '%s\n' "$LATEST"
GH
chmod +x "$work/bin/gh"
echo '[{"vulnerability": "CVE-2000-0001", "package": "libexample1", "until": "2999-12-31", "reason": "a test"}]' \
  > "$work/exceptions.json"
# weekly TAG: the weekly scan when the latest release is TAG, with its status and output.
weekly() {
  status=0
  output=$(env -u GITHUB_ACTIONS PATH="$work/bin:$PATH" LATEST="$1" REGISTRY="$registry" \
    EXCEPTIONS="$work/exceptions.json" bash "$root/scripts/scan-release.sh" --plain-http 2>&1) || status=$?
  [ "$status" -eq 1 ] || fail "status $status, not 1: $output"
}
weekly v1.2.4
for image in "${images[@]}"; do
  for platform in linux/amd64 linux/arm64; do
    [[ "$output" == *"scanned $registry/$image:1.2.4 for $platform"* ]] || fail "$image, $platform: $output"
  done
done
[[ "$output" == *"CVE-2000-0001 in libexample1 is not needed any more"* ]] || fail "$output"
weekly ""
[[ "$output" == *"nothing has been scanned"* ]] || fail "$output"
echo "ok 6 - the weekly scan finds the latest release by itself and fails with the list"

echo "all cases passed"
