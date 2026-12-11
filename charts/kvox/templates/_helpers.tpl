{{/*
Expand the name of the chart.
*/}}
{{- define "kvox.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "kvox.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "kvox.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "kvox.labels" -}}
helm.sh/chart: {{ include "kvox.chart" . }}
{{ include "kvox.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "kvox.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kvox.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Headless service name
*/}}
{{- define "kvox.headlessServiceName" -}}
{{- printf "%s-headless" (include "kvox.fullname" .) }}
{{- end }}

{{/*
Client TLS secret name
*/}}
{{- define "kvox.clientTlsSecretName" -}}
{{- if .Values.tls.client.existingSecret }}
{{- .Values.tls.client.existingSecret }}
{{- else }}
{{- printf "%s-client-tls" (include "kvox.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Peer TLS secret name
*/}}
{{- define "kvox.peerTlsSecretName" -}}
{{- if .Values.tls.peer.existingSecret }}
{{- .Values.tls.peer.existingSecret }}
{{- else }}
{{- printf "%s-peer-tls" (include "kvox.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Compute static `--peers` specification from StatefulSet ordinals 0..(replicaCount-1)
*/}}
{{- define "kvox.peersSpec" -}}
{{- $fullname := include "kvox.fullname" . -}}
{{- $headless := include "kvox.headlessServiceName" . -}}
{{- $ns := .Release.Namespace -}}
{{- $peerPort := .Values.service.peerPort -}}
{{- $clientPort := .Values.service.clientPort -}}
{{- $count := int .Values.replicaCount -}}
{{- range $i := until $count -}}
{{- if $i }},{{ end -}}
{{- $id := add $i 1 -}}
{{- printf "%d=%s-%d.%s.%s.svc.cluster.local:%d|%s-%d.%s.%s.svc.cluster.local:%d" $id $fullname $i $headless $ns (int $peerPort) $fullname $i $headless $ns (int $clientPort) -}}
{{- end -}}
{{- end }}
