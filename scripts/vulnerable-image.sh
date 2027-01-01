#!/usr/bin/env bash
# Makes the image with a known vulnerability that the tests scan, as an archive in the OCI format,
# like those of a release. It is made from nothing, is never run and holds only what the scanner
# reads: the name of the system, one of its packages and the package.json of minimist 0.0.8, whose
# vulnerability GHSA-xvch-5gv4-984h, critical and fixed in 0.2.4, has been known since 2022.
#
# Usage:
#   bash scripts/vulnerable-image.sh ARCHIVE [PLATFORMS]
#
# PLATFORMS is linux/amd64,linux/arm64 unless given. NO_PACKAGES=1 leaves the system's package out.
# Needs docker with a builder that writes the OCI format (docker/setup-buildx-action).
set -euo pipefail

archive=${1:?usage: vulnerable-image.sh ARCHIVE [PLATFORMS]}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/etc" "$work/root/var/lib/dpkg" "$work/root/usr/lib/node_modules/minimist"
printf 'ID=debian\nVERSION_ID="13"\nNAME="Debian GNU/Linux"\n' > "$work/root/etc/os-release"
if [ -z "${NO_PACKAGES:-}" ]; then
  printf 'Package: hd-test-package\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n\n' \
    > "$work/root/var/lib/dpkg/status"
fi
printf '{"name": "minimist", "version": "0.0.8"}\n' > "$work/root/usr/lib/node_modules/minimist/package.json"
printf 'FROM scratch\nCOPY root /\n' > "$work/Dockerfile"
docker buildx build --quiet --platform "${2:-linux/amd64,linux/arm64}" \
  --output "type=oci,dest=$archive" "$work" > /dev/null
