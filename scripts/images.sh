# The images of the product, sourced by the scripts that go through all of them
# (scripts/publish-images.sh, scripts/scan-release.sh, scripts/bills-of-materials.sh with its check,
# scripts/verify-release.sh, scripts/test-system-packages.sh, and scripts/test-publish-images.sh and
# scripts/test-verify-release.sh, which check them against deploy/Dockerfile and the workflows).
# shellcheck shell=bash disable=SC2034

images=(hd-core hd-assistant hd-zabbix hd-meshcentral)
