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
