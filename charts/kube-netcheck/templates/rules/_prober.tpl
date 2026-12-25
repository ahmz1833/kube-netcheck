{{- define "netcheck.rules.prober" -}}
{{- $build := include "netcheck.metric" (list . "netcheck_build_info") -}}
{{- $expr := printf "absent(%s)" $build -}}
{{- if .values.mesh.enabled -}}
  {{- $peers := include "netcheck.metric" (list . "netcheck_mesh_peer_up") -}}
  {{- $known := printf "group by (cluster, node, mode) (label_replace(%s, \"node\", \"$1\", \"target_node\", \"(.+)\"))" $peers -}}
  {{- $expr = printf "(%s unless on (cluster, node, mode) %s)\nor (%s unless on () %s)" $known $build $expr $peers -}}
{{- end -}}
{{- $rule := .rules.missing -}}
{{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
  {{- include "netcheck.add" (list $ "missing" $severity $level $expr "Missing kube-netcheck prober{{ with $labels.node }} on {{ . }} ({{ $labels.mode }}){{ end }}" "Check DaemonSet placement, pod health and scrape discovery.") -}}
{{- end -}}
{{- end -}}
