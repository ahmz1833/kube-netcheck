#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Helm --reuse-values uses the previous release defaults during an upgrade.
cp -R ../../charts/kube-netcheck "$work/previous"
yq -i 'del(.alerts.groups.mesh.rules.podPathDown)' "$work/previous/values.yaml"
helm template check "$work/previous" --set alerts.enabled=true >/dev/null

helm template check ../../charts/kube-netcheck -f all.yaml --show-only templates/rules.yaml |
  yq '.spec' > "$work/rules.yaml"
cp alerts.test.yaml "$work/"
cd "$work"
promtool check rules rules.yaml
promtool test rules alerts.test.yaml
