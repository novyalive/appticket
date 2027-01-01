#!/usr/bin/env bash
# Checks what the Helm chart renders for the installation's key (core.installationKey): the Secret it
# generates, which a render that reads no cluster makes anew every time, the one of the installation's own, for
# which it makes none, what the core is given and what the notes say. What only a cluster shows, a key that
# upgrades and an uninstall keep, is in scripts/test-standalone-install.sh and
# scripts/test-upgrade-guard.sh.
#
# Usage:
#   bash scripts/chart-installation-key.sh
#
# Needs `helm` only: nothing is installed and no cluster is contacted. It prints one line per
# case and exits with 1 when any case fails.
#
# Environment: CHART (the chart's directory, deploy/chart).
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=scripts/chart-checks.sh
source scripts/chart-checks.sh

own=(--set core.installationKey.existingSecret=hd-own-key)

# The key the chart generated, as the core gets it.
generated() {
  document installation-key.yaml Secret hd-installation-key \
    | sed -n 's/^  installation-key: "\(.*\)"$/\1/p' | base64 -d
}

render
expect_lines installation-key.yaml Secret hd-installation-key '    helm.sh/resource-policy: keep'
expect_lines installation-key.yaml Secret hd-installation-key 'immutable: true'
expect_lines core.yaml Deployment hd-core '            - name: HD_INSTALLATION_KEY
              valueFrom:
                secretKeyRef:
                  name: hd-installation-key
                  key: installation-key
                  # Without it the core starts, and says that the key is missing.
                  optional: true'
first=$(generated)
[[ $first =~ ^[0-9a-f]{64}$ ]] || problem "the generated key is not 64 hexadecimal digits"
finish "by default: a generated key of 64 hexadecimal digits, which helm uninstall keeps and nothing changes, for a core that starts without it too"

render
[ "$(generated)" != "$first" ] || problem "two renders generated the same key"
finish "without reading the cluster, every render generates another key"

# What a release of a chart without these values gives to an upgrade with --reuse-values.
render --set core.installationKey=null
[[ $(generated) =~ ^[0-9a-f]{64}$ ]] || problem "no key of 64 hexadecimal digits"
expect_line core.yaml '                  name: hd-installation-key'
finish "with the values of an earlier chart: a generated key as well"

render "${own[@]}" --set core.installationKey.secretKey=key
expect_none 'hd-installation-key'
expect_lines core.yaml Deployment hd-core '            - name: HD_INSTALLATION_KEY
              valueFrom:
                secretKeyRef:
                  name: hd-own-key
                  key: key
                  # Without it the core starts, and says that the key is missing.
                  optional: true'
finish "with existingSecret: the key from the named Secret, none generated"

notes
expect_note 'Secret hd-installation-key, which upgrades keep'
expect_note 'without reading the cluster, such as Argo CD'
expect_note 'core.installationKey.existingSecret'
expect_note 'keep a copy of it apart from them'
finish "the notes of a generated key: where it is, which case needs a Secret of one's own, and the copy"

notes "${own[@]}"
expect_note 'hd-own-key.'
expect_no_note 'core.installationKey.existingSecret'
expect_note 'keep a copy of it apart from them'
finish "the notes with existingSecret: the named Secret, and the copy"

lint "helm lint: with existingSecret" "${own[@]}"

summary
