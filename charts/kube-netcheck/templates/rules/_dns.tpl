{{- define "netcheck.rules.dns" -}}
{{- $resolvers := dict "clusterResolverDown" list "externalResolverDown" list -}}
{{- range $name, $resolver := .values.dns.resolvers -}}
  {{- if kindIs "map" $resolver -}}
    {{- $key := ternary "externalResolverDown" "clusterResolverDown" (not (empty $resolver.address)) -}}
    {{- $_ := set $resolvers $key (append (index $resolvers $key) (regexQuoteMeta $name)) -}}
  {{- end -}}
{{- end -}}
{{- $poisoned := include "netcheck.metric" (list . "netcheck_dns_poisoned") -}}
{{- range $key, $rule := .rules -}}
  {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
    {{- $args := list $ $key $severity $level -}}
    {{- if eq $key "poisoned" -}}
      {{- $total := include "netcheck.metric" (list $ "netcheck_dns_poisoned_total") -}}
      {{- $expr := printf "sum without (cidr) (increase(%s[%s])) > 0\nor %s == 1" $total $rule.window $poisoned -}}
      {{- include "netcheck.add" (concat $args (list $expr "Poisoned DNS answer for {{ $labels.query }} on {{ $labels.node }}" "Move to a clean upstream resolver. Check {{ $labels.resolver }} and flush affected caches.")) -}}
    {{- else if eq $key "answerMismatch" -}}
      {{- $up := include "netcheck.metric" (list $ "netcheck_dns_up") -}}
      {{- $ok := include "netcheck.metric" (list $ "netcheck_dns_answer_ok") -}}
      {{- $expr := printf "%s == 1 and %s == 0 and %s == 0" $up $poisoned $ok -}}
      {{- include "netcheck.add" (concat $args (list $expr "Unexpected DNS answer for {{ $labels.query }} on {{ $labels.node }}" "Check {{ $labels.type }} records and expected ranges on {{ $labels.resolver }}.")) -}}
    {{- else if index $resolvers $key -}}
      {{- $selector := printf "resolver=~%q" (join "|" (index $resolvers $key)) -}}
      {{- $up := include "netcheck.metric" (list $ "netcheck_dns_up" $selector) -}}
      {{- $expr := printf "max by (cluster, node, mode, resolver) (%s) == 0" $up -}}
      {{- include "netcheck.add" (concat $args (list $expr "DNS resolver {{ $labels.resolver }} failed on {{ $labels.node }}" "All queries failed. Check DNS reachability from {{ $labels.mode }} mode.")) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
