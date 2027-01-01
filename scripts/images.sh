# The images of the product, sourced by the scripts that go through all of them
# (scripts/publish-images.sh, scripts/scan-release.sh, scripts/test-system-packages.sh and
# scripts/test-publish-images.sh, which checks them against deploy/Dockerfile and
# .github/workflows/images.yml).
# shellcheck shell=bash disable=SC2034

images=(hd-core hd-assistant hd-zabbix hd-meshcentral)
