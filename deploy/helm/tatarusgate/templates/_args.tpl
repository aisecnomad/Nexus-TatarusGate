{{- define "gate.args" -}}
{{- $v := .root.Values -}}
{{- if eq .role "envoy" }}
- "-c"
- "/etc/gate/config.yaml"
- "--concurrency"
- "2"
- "--disable-hot-restart"
- "--log-level"
- "warning"
{{- else }}
- serve
{{- if or (eq .role "token") (hasPrefix "wal-" .role) }}
- "--config=/etc/gate/config"
{{- else }}
- "--listen=0.0.0.0:{{ .port }}"
- "--certificate-chain=/etc/gate/tls.crt"
- "--private-key=/etc/gate/tls.key"
- "--trust-bundle=/etc/gate/ca.crt"
- "--trust-domain={{ $v.trustDomain }}"
- "--issuer={{ $v.issuer }}"
- "--token-service={{ include "gate.identity" (dict "root" .root "role" "token") }}"
- "--trust-roots=/etc/gate/trust-roots.json"
- "--trust-roots-sha256={{ $v.trustRootsSha256 }}"
- "--working-certificates=/etc/gate/working.json"
{{- if eq .role "processor" }}
- "--envoy-client-certificate-chain=/etc/gate/egress.crt"
- "--envoy-client-private-key=/etc/gate/egress.key"
- "--sender-identity={{ include "gate.identity" (dict "root" .root "role" "envoy-client") }}"
- "--envoy={{ include "gate.identity" (dict "root" .root "role" "envoy") }}"
- "--token-service-address={{ include "gate.host" (dict "root" .root "role" "token") }}:8443"
- "--registry=/etc/gate/registry.json"
- "--policy-bundle=/etc/gate/policy.json"
- "--state-dir=/data/state"
- "--revocation-authority={{ include "gate.revocationHost" .root }}:{{ $v.revocation.port }}"
- "--revocation-authority-id={{ include "gate.peer" (dict "root" .root "peer" $v.revocation) }}"
- "--revocation-cluster={{ $v.cluster }}"
- "--revocation-entry-key=/etc/gate/revocation-entry.pub"
- "--revocation-freshness-key=/etc/gate/revocation-freshness.pub"
- "--node-key=/etc/gate/node.key"
- "--node-chain=/etc/gate/node-chain.json"
- "--message-timeout-ms=5000"
- "--evaluation-adapters"
- "--wal-access-version={{ $v.wal.accessVersion }}"
- "--wal-access-sha256={{ $v.wal.accessSha256 }}"
- "--wal-quorum=2"
{{- range $replica := list "wal-0" "wal-1" "wal-2" }}
{{- $ctx := dict "root" $.root "role" $replica }}
- "--wal-replica={{ include "gate.host" $ctx }}:7000={{ include "gate.identity" $ctx }}"
{{- end }}
{{- else }}
- "--resource={{ $v.resource }}"
- "--entry-catalog=/etc/gate/entry-catalog.json"
- "--decision-versions=/etc/gate/versions.json"
- "--backend-socket=/socket/private/records.sock"
- "--backend-credential=/etc/gate/credential"
- "--backend-uid=65531"
{{- end }}
{{- end }}
{{- end }}
{{- end -}}
