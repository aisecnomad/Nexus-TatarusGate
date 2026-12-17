{{- define "tg.name" -}}
{{- if le (len .Release.Name) 40 -}}{{ .Release.Name }}{{- else -}}{{ printf "%s-%s" (.Release.Name | trunc 31) (.Release.Name | sha256sum | trunc 8) }}{{- end -}}
{{- end -}}
{{- define "tg.labels" -}}
app.kubernetes.io/name: tatarusgate
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
{{- define "tg.selector" -}}
app.kubernetes.io/name: tatarusgate
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .component | quote }}
{{- end -}}
{{- define "tg.image" -}}
{{ printf "%s@%s" (required "image repository is required" .repository) (required "image sha256 digest is required" .digest) }}
{{- end -}}
{{- define "tg.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "tg.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 2000
fsGroup: 2000
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "tg.probe" -}}
startupProbe:
  tcpSocket: {port: service}
  periodSeconds: 2
  timeoutSeconds: 1
  failureThreshold: 60
readinessProbe:
  tcpSocket: {port: service}
  periodSeconds: 5
  timeoutSeconds: 1
  failureThreshold: 2
{{- end -}}
{{- define "tg.initResources" -}}
requests: {cpu: 10m, memory: 16Mi}
limits: {cpu: 100m, memory: 64Mi}
{{- end -}}
{{- define "tg.fileMode" -}}
0400
{{- end -}}
{{- define "tg.copy" -}}
set -eu
umask 077
mkdir -p /private/config
chmod 0700 /private/config
for path in /source/*; do
  test -f "$path"
  cp -L -- "$path" "/private/config/${path##*/}"
done
chmod {{ include "tg.fileMode" . }} /private/config/*
{{- end -}}
