# The images of the product and the platforms of each, sourced by the scripts that go through all of
# them (scripts/publish-images.sh, scripts/scan-release.sh, scripts/bills-of-materials.sh with its check,
# scripts/verify-release.sh, scripts/test-system-packages.sh and scripts/test-verify-release.sh, and
# scripts/test-publish-images.sh and scripts/release-jobs.sh, which check them against deploy/Dockerfile
# and the workflows); and what a tool that looks into images may do in its container
# (scripts/scan-images.sh, scripts/bills-of-materials.sh).
# shellcheck shell=bash disable=SC2034

images=(hd-core hd-assistant hd-zabbix hd-meshcentral)
architectures=(amd64 arm64)

# Nothing but what it is given: no capability, not even that of reading what its user may not, and a
# file system that it cannot write but for /tmp.
sandbox=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges)
