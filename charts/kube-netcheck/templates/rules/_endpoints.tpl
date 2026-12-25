{{- define "netcheck.rules.endpoints" -}}
{{- range $name, $target := .values.endpoints.targets -}}
  {{- if $target -}}
    {{- $tls := and (eq $target.type "http") (or (hasPrefix "https://" $target.url) $target.followRedirects) -}}
    {{- if hasKey $target "tlsCheck" -}}
      {{- $tls = $target.tlsCheck -}}
    {{- end -}}
    {{- $selector := printf "target=%q" $name -}}
    {{- $up := include "netcheck.metric" (list $ "netcheck_endpoint_up" $selector) -}}
    {{- $share := printf "avg by (cluster, target, family) (max by (cluster, target, family, node, mode) (%s) == bool 0)" $up -}}
    {{- $partial := printf "(%s > 0)" $share -}}
    {{- range $key := list "down" "partiallyDown" "tlsExpiry" -}}
      {{- $rule := index $.rules $key -}}
      {{- $levels := $rule.levels -}}
      {{- if hasKey (default dict $target.alerts) $key -}}
        {{- $levels = index $target.alerts $key -}}
      {{- end -}}
      {{- range $severity, $level := include "netcheck.levels" (list $rule $levels) | fromYaml -}}
        {{- $args := list $ $key $severity $level -}}
        {{- if eq $key "down" -}}
          {{- $expr := printf "%s >= %v" $share $level.threshold -}}
          {{- $partial = printf "%s\nunless (%s)" $partial $expr -}}
          {{- include "netcheck.add" (concat $args (list $expr "Endpoint {{ $labels.target }} is down over {{ $labels.family }}" "Check the service and its ingress path from the failing probers.")) -}}
        {{- else if eq $key "partiallyDown" -}}
          {{- include "netcheck.add" (concat $args (list $partial "Endpoint {{ $labels.target }} fails for some probers over {{ $labels.family }}" "Compare routes and egress policies on affected nodes.")) -}}
        {{- else if $tls -}}
          {{- $expiry := include "netcheck.metric" (list $ "netcheck_endpoint_tls_not_after_timestamp_seconds" $selector) -}}
          {{- $expr := printf "(%s - time()) / 86400 < %v and %s > 0" $expiry $level.days $expiry -}}
          {{- include "netcheck.add" (concat $args (list $expr "TLS certificate expiring on {{ $labels.target }}" "Inspect the served chain and renew the expiring certificate.")) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
