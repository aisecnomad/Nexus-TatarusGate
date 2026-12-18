{{/* Keep names stable on upgrades and short enough for Secret suffixes. */}}
{{- define "gate.prefix" -}}
{{- if gt (len .Release.Name) 24 -}}
{{- printf "tg-%s-%s" (.Release.Name | trunc 15 | trimSuffix "-") (.Release.Name | sha256sum | trunc 8) -}}
{{- else -}}tg-{{ .Release.Name }}{{- end -}}
{{- end -}}

{{- define "gate.labels" -}}
app.kubernetes.io/name: tatarusgate
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "gate.identity" -}}
{{- printf "spiffe://%s/ns/%s/sa/%s-%s" .root.Values.trustDomain .root.Release.Namespace (include "gate.prefix" .root) .role -}}
{{- end -}}

{{- define "gate.peer" -}}
{{- printf "spiffe://%s/ns/%s/sa/%s" .root.Values.trustDomain .peer.namespace .peer.serviceAccount -}}
{{- end -}}

{{- define "gate.host" -}}
{{- printf "%s-%s.%s.svc.%s" (include "gate.prefix" .root) .role .root.Release.Namespace .root.Values.clusterDomain -}}
{{- end -}}

{{- define "gate.revocationHost" -}}
{{- printf "%s.%s.svc.%s" .Values.revocation.service .Values.revocation.namespace .Values.clusterDomain -}}
{{- end -}}

{{- define "gate.security" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: {{ . }}
  runAsGroup: 65532
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
{{- end -}}

{{- define "gate.pod" -}}
automountServiceAccountToken: false
enableServiceLinks: false
nodeSelector:
  kubernetes.io/os: linux
  kubernetes.io/arch: amd64
{{- with .Values.image.pullSecret }}
imagePullSecrets:
  - name: {{ . | quote }}
{{- end }}
{{- end -}}

{{- define "gate.image" -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest | quote -}}
{{- end -}}

{{- define "gate.initImage" -}}
{{- printf "%s@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016" .Values.initRepository | quote -}}
{{- end -}}

{{- define "gate.envoyImage" -}}
{{- printf "%s@sha256:49d3e8b6246d1a804acffaebe42f2799edc77b77a37a97709ef742af90b6d223" .Values.envoyRepository | quote -}}
{{- end -}}

{{- define "gate.validate" -}}
{{- if contains "." .Release.Name -}}{{- fail "use a release name without dots" -}}{{- end -}}
{{- if and .Values.bootstrap (or .Release.IsUpgrade (not .Values.storage.create)) -}}
{{- fail "bootstrap requires a fresh install with new chart-owned volumes" -}}
{{- end -}}
{{- if and .Values.gateway.enabled (not .Values.bootstrap) -}}
{{- if not (eq .Values.gateway.evaluationAdapters true) -}}
{{- fail "this engineering chart requires explicit gateway.evaluationAdapters=true for the isolated read pilot" -}}
{{- end -}}
{{- $version := .Values.wal.accessVersion -}}
{{- if or (not (regexMatch "^(0|[1-9][0-9]{0,19})$" $version)) (and (eq (len $version) 20) (gt $version "18446744073709551615")) -}}
{{- fail "set wal.accessVersion to the quoted uint64 version from tatarus-wald check-config" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-f]{64}$" .Values.wal.accessSha256) -}}
{{- fail "set wal.accessSha256 to the signed payload digest from tatarus-wald check-config" -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "provide image.digest from the image manifest" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-f]{64}$" .Values.trustRootsSha256) -}}
{{- fail "provide the lower-case trustRootsSha256 from the key ceremony" -}}
{{- end -}}
{{- range $field := list "envoyRepository" "initRepository" "clusterDomain" "trustDomain" "issuer" "cluster" "resource" -}}
{{- if not (index $.Values $field) -}}{{ fail (printf "provide %s" $field) }}{{- end -}}
{{- end -}}
{{- range $field := list "agent" "edge" "revocation" -}}
{{- $peer := index $.Values $field -}}
{{- if or (not $peer.namespace) (not $peer.serviceAccount) -}}{{ fail (printf "provide %s.namespace and serviceAccount" $field) }}{{- end -}}
{{- end -}}
{{- range $field := list "auditor" "replay" -}}
{{- with (index $.Values $field) -}}
{{- if or (not .namespace) (not .serviceAccount) -}}{{ fail (printf "provide %s.namespace and serviceAccount" $field) }}{{- end -}}
{{- end -}}
{{- end -}}
{{- if not .Values.revocation.service -}}{{- fail "provide revocation.service" -}}{{- end -}}
{{- if not .Values.image.repository -}}{{- fail "provide image.repository" -}}{{- end -}}
{{- end -}}
