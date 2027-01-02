{{- define "securestor.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "securestor.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains (include "securestor.name" .) .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "securestor.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "securestor.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "securestor.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "securestor.selector" -}}
app.kubernetes.io/name: {{ include "securestor.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "securestor.secretName" -}}
{{- default (printf "%s-secrets" (include "securestor.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "securestor.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "securestor.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "securestor.pvcName" -}}
{{- default (printf "%s-storage" (include "securestor.fullname" .)) .Values.storage.persistence.existingClaim -}}
{{- end -}}

{{- /* "true" unless the environment is a development one: the same rule as the server's (config.IsProduction) */ -}}
{{- define "securestor.production" -}}
{{- if not (has (.Values.environment | toString | trim | lower) (list "" "development" "dev" "local" "test")) -}}true{{- end -}}
{{- end -}}

{{- /* "true" if scanners run in separate workers */ -}}
{{- define "securestor.scanWorkers" -}}
{{- $enabled := toString .Values.scanWorkers.enabled -}}
{{- if eq $enabled "auto" -}}
{{- include "securestor.production" . -}}
{{- else if eq $enabled "true" -}}true
{{- else if ne $enabled "false" -}}
{{- fail "scanWorkers.enabled must be auto, true or false" -}}
{{- end -}}
{{- end -}}

{{- /* "true" if api.extraEnv sets the variable: (dict "root" . "name" "X") */ -}}
{{- define "securestor.extraEnvSets" -}}
{{- $name := .name -}}
{{- range .root.Values.api.extraEnv -}}{{- if eq .name $name -}}true{{- end -}}{{- end -}}
{{- end -}}

{{- define "securestor.backupPvcName" -}}
{{- default (printf "%s-backups" (include "securestor.fullname" .)) .Values.backups.volume.existingClaim -}}
{{- end -}}
