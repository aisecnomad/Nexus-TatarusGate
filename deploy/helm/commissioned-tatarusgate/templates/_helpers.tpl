{{- define "tg.labels" -}}
app.kubernetes.io/name: tatarusgate
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .component }}
{{- if and (eq .component "wal") (hasKey . "ordinal") }}
tatarusgate.io/replica: {{ .ordinal | quote }}
{{- end }}
{{- end }}

{{- define "tg.validate" -}}
{{- range $role, $image := .Values.images -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$" $image) }}{{ fail (printf "images.%s must be a repository@sha256 digest" $role) }}{{ end -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-f]{64}$" .Values.trustRootsSha256) }}{{ fail "trustRootsSha256 must be a lowercase SHA-256 digest" }}{{ end -}}
{{- if not (has .Values.imagePullPolicy (list "IfNotPresent" "Always" "Never")) }}{{ fail "invalid imagePullPolicy" }}{{ end -}}
{{- if or (hasSuffix (repeat 64 "0") .Values.images.services) (eq .Values.trustRootsSha256 (repeat 64 "0")) }}{{ fail "set the actual images.services digest and independently pinned trustRootsSha256; use ci/render-values.yaml only for offline rendering" }}{{ end -}}
{{- if or (not (regexMatch "^[0-9a-f]{64}$" .Values.wal.accessSha256)) (eq .Values.wal.accessSha256 (repeat 64 "0")) }}{{ fail "set wal.accessSha256 to the verified WAL access payload digest" }}{{ end -}}
{{- if not (regexMatch "^[1-9][0-9]{0,19}$" .Values.wal.accessVersion) }}{{ fail "set wal.accessVersion to a positive decimal string" }}{{ end -}}
{{- $processor := get .Values.identitySecrets "processor" | default (printf "%s-processor-identity" .Release.Name) -}}
{{- $gateway := get .Values.identitySecrets "gateway" | default (printf "%s-gateway-identity" .Release.Name) -}}
{{- $client := .Values.envoyClientSecret | default (printf "%s-envoy-client-identity" .Release.Name) -}}
{{- if ne (len (uniq (list $processor $gateway $client))) 3 }}{{ fail "set distinct identity Secrets for the processor, gateway and Envoy client" }}{{ end -}}
{{- $ids := concat (list .Values.identities.agent .Values.identities.gateway .Values.identities.processor .Values.identities.envoyClient .Values.identities.connector .Values.identities.tokenService .Values.identities.revocation) .Values.identities.wal -}}
{{- if or (ne (len .Values.identities.wal) 3) (ne (len (uniq $ids)) 10) }}{{ fail "set distinct SPIFFE IDs for all roles, including the envoy client and three WAL replicas" }}{{ end -}}
{{- range $ids }}{{ if not (hasPrefix (printf "spiffe://%s/" $.Values.trustDomain) .) }}{{ fail "identity is outside trustDomain" }}{{ end }}{{ end -}}
{{- range $name, $selector := dict "client" .Values.client "tokenEntry" .Values.tokenEntry -}}
{{- if ne (empty $selector.podLabels) (empty $selector.namespaceLabels) }}{{ fail (printf "set both %s namespaceLabels and podLabels to admit callers" $name) }}{{ end -}}
{{- end -}}
{{- end -}}

{{- define "tg.lockdown" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: ["ALL"]}
{{- end -}}

{{- define "tg.roleArgs" -}}
{{- $v := .root.Values -}}
{{- $p := .root.Release.Name -}}
{{- $i := "/run/tatarus/identity" -}}
{{- $c := "/run/tatarus/config" -}}
{{- if eq .component "processor" -}}
{{- $args := list "serve"
    "--listen" "127.0.0.1:9443"
    "--certificate-chain" (printf "%s/tls.crt" $i)
    "--private-key" (printf "%s/tls.key" $i)
    "--envoy-client-certificate-chain" "/run/tatarus/envoy-client/tls.crt"
    "--envoy-client-private-key" "/run/tatarus/envoy-client/tls.key"
    "--sender-identity" $v.identities.envoyClient
    "--trust-bundle" (printf "%s/ca.crt" $i)
    "--trust-domain" $v.trustDomain
    "--envoy" $v.identities.gateway
    "--issuer" $v.issuer
    "--token-service" $v.identities.tokenService
    "--token-service-address" (printf "%s-tokend:8443" $p)
    "--trust-roots" (printf "%s/trust-roots.json" $c)
    "--trust-roots-sha256" $v.trustRootsSha256
    "--registry" (printf "%s/registry.json" $c)
    "--working-certificates" (printf "%s/working-certificates.json" $c)
    "--policy-bundle" (printf "%s/policy-bundle.json" $c)
    "--state-dir" "/var/lib/tatarus/private"
    "--revocation-authority" (printf "%s-revocation:8443" $p)
    "--revocation-authority-id" $v.identities.revocation
    "--revocation-cluster" $v.revocationCluster
    "--revocation-entry-key" (printf "%s/entry.pub" $c)
    "--revocation-freshness-key" (printf "%s/freshness.pub" $c)
    "--node-key" (printf "%s/node.key" $i)
    "--node-chain" (printf "%s/node-chain.json" $c)
    "--message-timeout-ms" "5000"
    "--wal-access-version" $v.wal.accessVersion
    "--wal-access-sha256" $v.wal.accessSha256
    "--wal-quorum" "2" -}}
{{- if eq $v.adapterMode "evaluation" -}}
{{- $args = append $args "--evaluation-adapters" -}}
{{- else -}}
{{- $args = concat $args (list "--security-adapters" (printf "%s/security-adapters.json" $i)) -}}
{{- end -}}
{{- range $n, $id := $v.identities.wal }}{{ $args = concat $args (list "--wal-replica" (printf "%s-wal-%d:8443=%s" $p $n $id)) }}{{ end -}}
{{ toJson $args }}
{{- else if eq .component "connector" -}}
{{ toJson (list "serve"
    "--listen" "0.0.0.0:8443"
    "--certificate-chain" (printf "%s/tls.crt" $i)
    "--private-key" (printf "%s/tls.key" $i)
    "--trust-bundle" (printf "%s/ca.crt" $i)
    "--trust-domain" $v.trustDomain
    "--resource" $v.resource
    "--issuer" $v.issuer
    "--token-service" $v.identities.tokenService
    "--trust-roots" (printf "%s/trust-roots.json" $c)
    "--trust-roots-sha256" $v.trustRootsSha256
    "--entry-catalog" (printf "%s/catalog.json" $c)
    "--decision-versions" (printf "%s/versions.json" $c)
    "--working-certificates" (printf "%s/working-certificates.json" $c)
    "--backend-socket" "/run/backend/private/records.sock"
    "--backend-credential" "/run/tatarus/private/credential"
    "--backend-uid" "10013") }}
{{- else if eq .component "revocation" -}}
{{ toJson (list "serve" "--dir" "/var/lib/tatarus/private/operator" "--journal" "/var/lib/tatarus/private/journal" "--cluster" $v.revocationCluster "--key" (printf "%s/entry.key" $i) "--freshness-key" (printf "%s/freshness.key" $i) "--network-config" (printf "%s/network.json" $c)) }}
{{- else -}}
{{ toJson (list "serve" "--config" (printf "%s/%s.json" $c .component)) }}
{{- end -}}
{{- end -}}
