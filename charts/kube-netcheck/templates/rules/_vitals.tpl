{{- define "netcheck.rules.node" -}}
{{- $job := .selectors.nodeExporter -}}
{{- range $key, $rule := .rules -}}
  {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
    {{- $args := list $ $key $severity $level -}}
    {{- if eq $key "notReady" -}}
      {{- $ready := include "netcheck.metric" (list $ "kube_node_status_condition" $.selectors.kubeStateMetrics "condition=\"Ready\"" "status=\"true\"") -}}
      {{- $expr := printf "max by (cluster, node) (%s) == 0" $ready -}}
      {{- include "netcheck.add" (concat $args (list $expr "Node {{ $labels.node }} is not ready" "Inspect node conditions and kubelet events.")) -}}
    {{- else if eq $key "diskFree" -}}
      {{- $available := include "netcheck.metric" (list $ "node_filesystem_avail_bytes" $job $rule.filesystemSelector) -}}
      {{- $size := include "netcheck.metric" (list $ "node_filesystem_size_bytes" $job $rule.filesystemSelector) -}}
      {{- $expr := printf "%s / %s < %v" $available $size $level.threshold -}}
      {{- include "netcheck.add" (concat $args (list $expr "Low disk space on {{ $labels.instance }}" "Check usage of {{ $labels.mountpoint }} and identify growing files.")) -}}
    {{- else if eq $key "memoryAvailable" -}}
      {{- $available := include "netcheck.metric" (list $ "node_memory_MemAvailable_bytes" $job) -}}
      {{- $total := include "netcheck.metric" (list $ "node_memory_MemTotal_bytes" $job) -}}
      {{- $expr := printf "%s / %s < %v" $available $total $level.threshold -}}
      {{- include "netcheck.add" (concat $args (list $expr "Low available memory on {{ $labels.instance }}" "Identify the largest memory consumers and check eviction events.")) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "netcheck.rules.workloads" -}}
{{- $job := .selectors.kubeStateMetrics -}}
{{- $namespaces := .selectors.workloadNamespaces -}}
{{- range $key, $rule := .rules -}}
  {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
    {{- $args := list $ $key $severity $level -}}
    {{- if eq $key "crashLooping" -}}
      {{- $waiting := include "netcheck.metric" (list $ "kube_pod_container_status_waiting_reason" $job $namespaces "reason=\"CrashLoopBackOff\"") -}}
      {{- $expr := printf "max by (cluster, namespace, pod, container) (max_over_time(%s[%s])) > 0" $waiting $rule.window -}}
      {{- include "netcheck.add" (concat $args (list $expr "Container {{ $labels.container }} is crash looping" "Check previous logs and events for {{ $labels.namespace }}/{{ $labels.pod }}.")) -}}
    {{- else if eq $key "replicasMissing" -}}
      {{- $comparisons := list -}}
      {{- $metrics := dict "deployment" (list "spec_replicas" "status_replicas_available") "statefulset" (list "replicas" "status_replicas_ready") "daemonset" (list "status_desired_number_scheduled" "status_number_available") -}}
      {{- range $kind, $suffixes := $metrics -}}
        {{- $counts := list -}}
        {{- range $suffix := $suffixes -}}
          {{- $metric := include "netcheck.metric" (list $ (printf "kube_%s_%s" $kind $suffix) $job $namespaces) -}}
          {{- $counts = append $counts (printf "max by (cluster, namespace, %s) (%s)" $kind $metric) -}}
        {{- end -}}
        {{- $comparisons = append $comparisons (join " > " $counts) -}}
      {{- end -}}
      {{- include "netcheck.add" (concat $args (list (join "\nor " $comparisons) "Missing replicas for {{ $labels.namespace }}/{{ or $labels.deployment $labels.statefulset $labels.daemonset }}" "Check rollout status, scheduling and readiness failures.")) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "netcheck.rules.coredns" -}}
{{- $job := .selectors.coredns -}}
{{- range $key, $rule := .rules -}}
  {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
    {{- $args := list $ $key $severity $level -}}
    {{- if eq $key "down" -}}
      {{- $up := include "netcheck.metric" (list $ "up" $job) -}}
      {{- $expr := printf "max by (cluster) (%s) == 0 or absent(%s)" $up $up -}}
      {{- include "netcheck.add" (concat $args (list $expr "No CoreDNS target is up" "Check DNS pods and scrape discovery.")) -}}
    {{- else if eq $key "servfail" -}}
      {{- $errors := include "netcheck.metric" (list $ "coredns_dns_responses_total" $job "rcode=\"SERVFAIL\"") -}}
      {{- $total := include "netcheck.metric" (list $ "coredns_dns_responses_total" $job) -}}
      {{- $expr := printf "sum by (cluster) (rate(%s[%s])) / sum by (cluster) (rate(%s[%s])) > %v" $errors $rule.window $total $rule.window $level.threshold -}}
      {{- include "netcheck.add" (concat $args (list $expr "High CoreDNS SERVFAIL rate" "Inspect CoreDNS logs and test upstream resolution.")) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
