{{- define "netcheck.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "netcheck.fullname" -}}
{{- $name := include "netcheck.name" . -}}
{{- $base := ternary .Release.Name (printf "%s-%s" .Release.Name $name) (contains $name .Release.Name) -}}
{{- default $base .Values.fullnameOverride | trunc 58 | trimSuffix "-" -}}
{{- end -}}

{{- define "netcheck.selector" -}}
app.kubernetes.io/name: {{ include "netcheck.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "netcheck.labels" -}}
{{ include "netcheck.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "netcheck.account" -}}
{{- default (ternary (include "netcheck.fullname" .) "default" .Values.serviceAccount.create) .Values.serviceAccount.name -}}
{{- end -}}

{{- define "netcheck.secretEnv" -}}
{{- printf "NETCHECK_HEADER_%s" (toJson . | sha256sum | trunc 16 | upper) -}}
{{- end -}}

{{- define "netcheck.dropNulls" -}}
{{- range $key, $value := . -}}
  {{- if kindIs "invalid" $value -}}
    {{- $_ := unset $ $key -}}
  {{- else if kindIs "map" $value -}}
    {{- include "netcheck.dropNulls" $value -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "netcheck.config" -}}
{{- $config := pick .Values "ipFamilies" "mesh" "dns" "endpoints" "reputation" | deepCopy -}}
{{- include "netcheck.dropNulls" $config -}}
{{- range $query := $config.dns.queries -}}
  {{- $_ := set $query "name" (tpl $query.name $) -}}
{{- end -}}
{{- range $target := $config.endpoints.targets -}}
  {{- $_ := unset $target "alerts" -}}
{{- end -}}
{{- range $name, $provider := $config.reputation.providers.http -}}
  {{- $headers := dict -}}
  {{- range $header, $_ := $provider.secretHeaders -}}
    {{- $_ := set $headers $header (include "netcheck.secretEnv" (list $name $header)) -}}
  {{- end -}}
  {{- $_ := unset $provider "secretHeaders" -}}
  {{- if $headers -}}
    {{- $_ := set $provider "headersFromEnv" $headers -}}
  {{- end -}}
{{- end -}}
{{- toYaml $config -}}
{{- end -}}
