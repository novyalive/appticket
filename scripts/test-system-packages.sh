#!/usr/bin/env bash
# Tests that the images get the newer packages of the system at every build, also with a full cache
# (the stage system of deploy/Dockerfile, which the four images start from). It builds that stage on
# a base image and from a package mirror made here, with a package that gets a new version between
# one build and the next, so that it does not wait for Debian to publish one:
#
#   1. the first build leaves the package as the mirror has it, and nothing of apt's behind;
#   2. with a newer version in the mirror and the same HD_SYSTEM_UPDATE, the build is taken whole
#      from the cache: it is full;
#   3. with another HD_SYSTEM_UPDATE the package is updated, with one that it now depends on;
#   4. no program of the image has more rights than in the base image;
#   5. a build whose mirror does not answer fails;
#   6. each workflow's build of deploy/Dockerfile gives HD_SYSTEM_UPDATE its run's own value, and
#      each of the four images starts from that stage.
#
# Usage:
#   bash scripts/test-system-packages.sh
#
# Needs docker (its own builder, not one of docker/setup-buildx-action: the stage reaches the mirror
# on the host's network) and python3, for the mirror on 127.0.0.1:25467 (PORT). It removes the images
# that it makes.
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=scripts/images.sh
source scripts/images.sh
port=${PORT:-25467}
base=hd-test-system-base:test
built=hd-test-system:test
work=$(mktemp -d)
server=

stop_mirror() {
  [ -z "$server" ] || { kill "$server" && wait "$server"; } 2> /dev/null || true
  server=
}
clean_up() {
  stop_mirror
  docker rm -f hd-test-system-packages > /dev/null 2>&1 || true
  docker rmi -f "$built" "$base" > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap clean_up EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# The base image of the Dockerfile, with the package at version 1 and only the mirror to update from.
debian=$(sed -n 's/^FROM \(.*\) AS system$/\1/p' deploy/Dockerfile)
[ -n "$debian" ] || fail "deploy/Dockerfile has no stage system"
mkdir "$work/base" "$work/mirror" "$work/context"
cat > "$work/base/Dockerfile" <<DOCKER
FROM $debian
RUN set -eu \\
 && rm -rf /etc/apt/sources.list.d/* \\
 && echo 'deb [trusted=yes] http://127.0.0.1:$port ./' > /etc/apt/sources.list \\
 && package() { \\
      mkdir -p "/made/\$1/DEBIAN" "/made/mirror" \\
      && printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.com>\nDescription: made for a test\n%b' \\
           "\$2" "\$3" "\${4:-}" > "/made/\$1/DEBIAN/control" \\
      && dpkg-deb --build "/made/\$1" "/made/mirror/\$1.deb"; \\
    } \\
 && package old hd-test-package 1 \\
 && package new hd-test-package 2 'Depends: hd-test-dependency\n' \\
 && package dependency hd-test-dependency 1 \\
 && dpkg -i /made/mirror/old.deb
DOCKER
docker build -q -t "$base" "$work/base" > /dev/null
docker create --name hd-test-system-packages "$base" > /dev/null
docker cp hd-test-system-packages:/made "$work/made" > /dev/null
docker rm hd-test-system-packages > /dev/null

# mirror NAME...: the mirror has these packages and no other.
mirror() {
  local name
  rm -f "$work/mirror"/*
  for name in "$@"; do
    cp "$work/made/mirror/$name.deb" "$work/mirror/"
    cat "$work/made/$name/DEBIAN/control"
    printf 'Filename: ./%s.deb\nSize: %s\nSHA256: %s\n\n' "$name" \
      "$(stat -c %s "$work/mirror/$name.deb")" "$(sha256sum "$work/mirror/$name.deb" | cut -d ' ' -f 1)"
  done > "$work/Packages"
  mv "$work/Packages" "$work/mirror/Packages"
}

sed "s|^FROM .* AS system\$|FROM $base AS system|" deploy/Dockerfile > "$work/Dockerfile"
# build VALUE: the stage system, with VALUE as HD_SYSTEM_UPDATE.
build() {
  docker build --network host -f "$work/Dockerfile" --target system \
    --build-arg HD_SYSTEM_UPDATE="$1" -t "$built" "$work/context" > "$work/build.log" 2>&1
}
built_or_fail() {
  build "$1" || { cat "$work/build.log" >&2; fail "the stage system does not build"; }
}
# packages: the test's packages in the image, as name=version.
packages() {
  # shellcheck disable=SC2016 # dpkg-query's own fields
  docker run --rm "$built" dpkg-query -W -f '${Package}=${Version} ' 'hd-test-*'
}
same() {
  [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"
}

python3 -m http.server "$port" --bind 127.0.0.1 --directory "$work/mirror" > /dev/null 2>&1 &
server=$!

mirror old
for _ in $(seq 50); do
  if curl -sf "http://127.0.0.1:$port/Packages" > /dev/null; then break; fi
  sleep 0.2
done

built_or_fail first
same "the package after the first build" "$(packages)" "hd-test-package=1 "
same "what apt leaves" \
  "$(docker run --rm "$built" sh -c 'ls /var/lib/apt/lists; ls /var/cache/apt/archives/*.deb 2> /dev/null')" ""
echo "ok 1 - the first build, and nothing of apt's left behind"

mirror new dependency
built_or_fail first
same "the package from the cache" "$(packages)" "hd-test-package=1 "
echo "ok 2 - the same build again is taken from the cache"

built_or_fail second
same "the packages after an update" "$(packages)" "hd-test-dependency=1 hd-test-package=2 "
echo "ok 3 - with a full cache, the newer package is taken, and one that it now needs"

privileged() {
  docker run --rm "$1" find / -xdev -type f -perm /6000 -printf '%M %u:%g %p\n' | sort
}
same "the programs that run with more rights" "$(privileged "$built")" "$(privileged "$base")"
echo "ok 4 - no program has more rights than in the base image"

stop_mirror
if build third; then fail "the build goes on without its mirror"; fi
grep -qF "Failed to fetch http://127.0.0.1:$port/" "$work/build.log" \
  || { cat "$work/build.log" >&2; fail "the build does not fail for its mirror"; }
echo "ok 5 - without its mirror the build fails"

value="HD_SYSTEM_UPDATE=\${{ github.run_id }}-\${{ github.run_attempt }}"
for workflow in .github/workflows/*.yml; do
  builds=$(grep -cE '^ +file: deploy/Dockerfile$' "$workflow" || true)
  values=$(grep -cE '^ +(build-args: )?HD_SYSTEM_UPDATE=' "$workflow" || true)
  own=$(grep -cF "$value" "$workflow" || true)
  if [ "$builds" != "$values" ] || [ "$builds" != "$own" ]; then
    fail "$workflow builds deploy/Dockerfile $builds times and gives $value $own times"
  fi
done
for image in "${images[@]}"; do
  grep -qx "FROM system AS ${image#hd-}" deploy/Dockerfile || fail "$image does not start from the stage system"
done
same "how many stages start from it" "$(grep -c '^FROM system ' deploy/Dockerfile)" "${#images[@]}"
same "how many stages start from Debian" "$(grep -c '^FROM .*/debian:' deploy/Dockerfile)" 1
echo "ok 6 - each build of the workflows asks for the updates, for the four images"

echo "all cases passed"
