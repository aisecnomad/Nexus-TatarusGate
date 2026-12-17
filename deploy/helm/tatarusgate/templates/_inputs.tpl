{{- define "gate.projected" -}}
{{- $prefix := include "gate.prefix" .root -}}
{{- $revision := .root.Values.inputsRevision -}}
{{- $role := .role -}}
{{- $identityRevision := $revision -}}
{{- if has $role (list "processor" "connector" "envoy") -}}
  {{- $identityRevision = .root.Values.gateway.identityRevision -}}
{{- end -}}
{{- $signed := list -}}
{{- if eq $role "processor" -}}
  {{- $signed = list "trust-roots.json" "registry.json" "policy.json" "revocation-entry.pub" "revocation-freshness.pub" -}}
{{- else if eq $role "connector" -}}
  {{- $signed = list "trust-roots.json" "entry-catalog.json" "versions.json" -}}
{{- else if eq $role "token" -}}
  {{- $signed = list "trust-roots.json" "entry-catalog.json" "revocation-entry.pub" "revocation-freshness.pub" -}}
{{- else if hasPrefix "wal-" $role -}}
  {{- $signed = list "trust-roots.json" "wal-access.json" -}}
{{- end -}}
projected:
  # This volume is visible only inside the unprivileged staging container.
  # The application receives private regular files on a separate tmpfs.
  defaultMode: 292
  sources:
    {{- if ne $role "backend" }}
    - secret:
        name: {{ $prefix }}-{{ $role }}-identity-{{ $identityRevision }}
        items:
          - {key: tls.crt, path: tls.crt}
          - {key: tls.key, path: tls.key}
          - {key: ca.crt, path: ca.crt}
    {{- end }}
    {{- if or (eq $role "envoy") (eq $role "processor") }}
    - secret:
        name: {{ $prefix }}-envoy-client-identity-{{ $identityRevision }}
        items:
          - {key: tls.crt, path: egress.crt}
          - {key: tls.key, path: egress.key}
    {{- end }}
    {{- if or (eq $role "processor") (eq $role "token") }}
    - secret:
        name: {{ $prefix }}-{{ $role }}-audit-{{ $identityRevision }}
        items:
          - {key: node.key, path: node.key}
          - {key: node-chain.json, path: node-chain.json}
    {{- end }}
    {{- if or (eq $role "backend") (eq $role "connector") }}
    - secret:
        name: {{ $prefix }}-credential-{{ $revision }}
        items: [{key: credential, path: credential}]
    {{- end }}
    {{- if or (eq $role "processor") (eq $role "connector") }}
    - configMap:
        name: {{ $prefix }}-working-{{ .root.Values.gateway.workingRevision }}
        items: [{key: working.json, path: working.json}]
    {{- end }}
    {{- if $signed }}
    - configMap:
        name: {{ $prefix }}-signed-{{ $revision }}
        items:
          {{- range $file := $signed }}
          - {key: {{ $file }}, path: {{ $file }}}
          {{- end }}
    {{- end }}
    {{- if or (eq $role "envoy") (eq $role "token") (hasPrefix "wal-" $role) }}
    - configMap:
        name: {{ $prefix }}-config
        items: [{key: {{ $role }}, path: {{ ternary "config.yaml" "config" (eq $role "envoy") }}}]
    {{- end }}
{{- end -}}

{{- define "gate.stage" -}}
- name: stage-{{ .role }}
  image: {{ include "gate.initImage" .root }}
  {{- include "gate.security" (ternary 65531 65532 (eq .role "backend")) | nindent 2 }}
  command: ["python3", "-IB", "-c"]
  args:
    - |
      {{- .root.Files.Get "files/stage.py" | nindent 6 }}
    - {{ .role }}
  volumeMounts:
    - {name: inputs-{{ .role }}, mountPath: /inputs, readOnly: true}
    - {name: runtime-{{ .role }}, mountPath: /runtime}
    {{- if eq .role "token" }}
    - {name: keys, mountPath: /keys, readOnly: true}
    {{- end }}
    {{- if eq .role "backend" }}
    - {name: socket, mountPath: /socket}
    {{- end }}
{{- end -}}
