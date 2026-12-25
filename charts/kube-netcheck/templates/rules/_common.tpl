{{- define "netcheck.metric" -}}
{{- $context := first . -}}
{{- $selectors := prepend (slice . 2) $context.selectors.global | compact -}}
{{- printf "%s{%s}" (index . 1) (join "," $selectors) -}}
{{- end -}}

{{- define "netcheck.levels" -}}
{{- $rule := first . -}}
{{- $levels := dict -}}
{{- if $rule.enabled -}}
  {{- range $severity, $level := last . -}}
    {{- if and (kindIs "map" $level) (or (not (hasKey $level "enabled")) $level.enabled) -}}
      {{- $_ := set $levels $severity $level -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- toYaml $levels -}}
{{- end -}}

{{- define "netcheck.add" -}}
{{- $ctx := first . -}}
{{- $alerts := $ctx.values.alerts -}}
{{- $name := printf "Netcheck%s%s" (title $ctx.name) (title (index . 1)) -}}
{{- $labels := merge (dict "severity" (index . 2)) $alerts.ruleLabels -}}
{{- $annotations := dict "summary" (index . 5) "description" (index . 6) -}}
{{- with $alerts.runbookUrl -}}
  {{- $_ := set $annotations "runbook_url" (printf "%s/%s" (trimSuffix "/" .) $name) -}}
{{- end -}}
{{- $_ := merge $annotations $alerts.ruleAnnotations -}}
{{- $rule := dict "alert" $name "expr" (index . 4 | trim) "for" (default "0m" (index . 3).for) "labels" $labels "annotations" $annotations -}}
{{- $_ := set $ctx "output" (append $ctx.output $rule) -}}
{{- end -}}
