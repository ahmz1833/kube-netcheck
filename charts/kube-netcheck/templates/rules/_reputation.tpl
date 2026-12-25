{{- define "netcheck.rules.reputation" -}}
{{- range $key, $rule := .rules -}}
  {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
    {{- $args := list $ $key $severity $level -}}
    {{- if eq $key "unexpectedIp" -}}
      {{- $expected := include "netcheck.metric" (list $ "netcheck_egress_ip_expected") -}}
      {{- include "netcheck.add" (concat $args (list (printf "%s == 0" $expected) "Unexpected egress IP on {{ $labels.node }}" "Compare the current {{ $labels.family }} address with expectedIps.")) -}}
    {{- else if eq $key "ipChanged" -}}
      {{- $changes := include "netcheck.metric" (list $ "netcheck_egress_ip_changes_total") -}}
      {{- $expr := printf "increase(%s[%s]) > 0" $changes $rule.window -}}
      {{- include "netcheck.add" (concat $args (list $expr "Egress IP changed on {{ $labels.node }}" "Check NAT and routing changes for {{ $labels.family }}.")) -}}
    {{- else if eq $key "stale" -}}
      {{- $conditions := list -}}
      {{- range $name := list "netcheck_egress_ip_last_success_timestamp_seconds" "netcheck_reputation_last_success_timestamp_seconds" -}}
        {{- $last := include "netcheck.metric" (list $ $name) -}}
        {{- $conditions = append $conditions (printf "(%s == 0 or time() - %s > %v)" $last $last $level.ageSeconds) -}}
      {{- end -}}
      {{- include "netcheck.add" (concat $args (list (join "\nor " $conditions) "Stale egress checks on {{ $labels.node }}" "Check IP lookup access, provider credentials and rate limits.")) -}}
    {{- else -}}
      {{- $policy := eq $key "policyListed" -}}
      {{- $selector := ternary "category=\"policy\"" "category!=\"policy\"" $policy -}}
      {{- $listed := include "netcheck.metric" (list $ "netcheck_reputation_listed" $selector) -}}
      {{- $action := ternary "Review the provider policy for this address range." "Investigate outbound activity before requesting removal." $policy -}}
      {{- include "netcheck.add" (concat $args (list (printf "%s == 1" $listed) "Egress IP on {{ $labels.node }} listed by {{ $labels.provider }}" $action)) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
