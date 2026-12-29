{{- define "nozdormu-gateway.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-nozdormu-gateway" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "nozdormu-gateway.automaticHttps" -}}
{{- if and .Values.defaultGateway.enabled (not .Values.defaultGateway.tlsSecretName) (has (toString .Values.features.autoTls) (list "true" "on" "on-demand")) -}}true{{- end -}}
{{- end -}}

{{- define "nozdormu-gateway.hub" -}}
{{- printf "%s-hub" (include "nozdormu-gateway.fullname" . | trunc 59 | trimSuffix "-") -}}
{{- end -}}

{{- define "nozdormu-gateway.controller" -}}
{{- if .Values.watchHub.enabled -}}
{{- include "nozdormu-gateway.hub" . -}}
{{- else -}}
{{- include "nozdormu-gateway.fullname" . -}}
{{- end -}}
{{- end -}}

{{- define "nozdormu-gateway.audience" -}}
{{- printf "https://%s.%s.svc" (include "nozdormu-gateway.hub" .) .Release.Namespace -}}
{{- end -}}

{{- define "nozdormu-gateway.features" -}}
[features]
waf = "{{ .Values.features.waf }}"
cache_l1 = "{{ .Values.features.cacheL1 }}"
cache_l2_nvme = "{{ .Values.features.cacheL2Nvme }}"
origin_shield = "{{ .Values.features.originShield }}"
auto_tls = "{{ if eq (printf "%v" .Values.features.autoTls) "false" }}off{{ else if eq (printf "%v" .Values.features.autoTls) "true" }}on{{ else }}{{ .Values.features.autoTls }}{{ end }}"
{{- end -}}
