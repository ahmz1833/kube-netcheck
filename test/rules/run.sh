#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

helm template check ../../charts/kube-netcheck -f all.yaml --show-only templates/rules.yaml |
  yq '.spec' > "$work/rules.yaml"
cp alerts.test.yaml "$work/"
cd "$work"
promtool check rules rules.yaml
promtool test rules alerts.test.yaml
