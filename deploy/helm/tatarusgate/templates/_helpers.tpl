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
{{- if not (regexMatch "^[0-9a-f]{64}$" .Values.walAccess.sha256) }}{{ fail "walAccess.sha256 must be a lowercase SHA-256 digest" }}{{ end -}}
{{- if lt (int .Values.walAccess.version) 1 }}{{ fail "walAccess.version must be at least 1" }}{{ end -}}
{{- if not (has .Values.imagePullPolicy (list "IfNotPresent" "Always" "Never")) }}{{ fail "invalid imagePullPolicy" }}{{ end -}}
{{- if or (hasSuffix (repeat 64 "0") .Values.images.services) (eq .Values.trustRootsSha256 (repeat 64 "0")) (eq .Values.walAccess.sha256 (repeat 64 "0")) }}{{ fail "set the actual images.services digest, independently pinned trustRootsSha256, and walAccess.sha256; use ci/render-values.yaml only for offline rendering" }}{{ end -}}
{{- if and (ne .Values.securityAdaptersConfig "") .Values.evaluationAdapters }}{{ fail "securityAdaptersConfig cannot be combined with evaluationAdapters=true" }}{{ end -}}
{{- if and (eq .Values.securityAdaptersConfig "") (not .Values.evaluationAdapters) }}{{ fail "set securityAdaptersConfig to arm the security adapters, or explicitly set evaluationAdapters=true for isolated evaluation" }}{{ end -}}
{{- if and .Values.testEnvironmentPublicationCheck (ne .Values.evaluationAdapters true) }}{{ fail "testEnvironmentPublicationCheck requires an isolated evaluation deployment" }}{{ end -}}
{{- if and .Values.testEnvironmentDelegationCheck (ne .Values.evaluationAdapters true) }}{{ fail "testEnvironmentDelegationCheck requires an isolated evaluation deployment" }}{{ end -}}
{{- if and .Values.revocationDrillTiming (ne .Values.evaluationAdapters true) }}{{ fail "revocationDrillTiming requires evaluationAdapters=true for an isolated exercise" }}{{ end -}}
{{- if and (ne .Values.securityAdaptersConfig "") (not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]*$" .Values.securityAdaptersConfig)) }}{{ fail "securityAdaptersConfig must be a non-hidden regular file name without path separators" }}{{ end -}}
{{- $processor := get .Values.identitySecrets "processor" | default (printf "%s-processor-identity" .Release.Name) -}}
{{- $gateway := get .Values.identitySecrets "gateway" | default (printf "%s-gateway-identity" .Release.Name) -}}
{{- $clientSecret := .Values.envoyClientSecret | default (printf "%s-envoy-client-identity" .Release.Name) -}}
{{- if ne (len (uniq (list $processor $gateway $clientSecret))) 3 }}{{ fail "set distinct identity Secrets for the processor, gateway and Envoy client" }}{{ end -}}
{{- $suffixes := list "processor" "connector" "tokend" "revocation" "wal-0" "wal-1" "wal-2" -}}
{{- $allSecrets := list $gateway $clientSecret (.Values.backendCredentialSecret | default (printf "%s-backend-credential" .Release.Name)) (.Values.tokenKeyStoreSecret | default (printf "%s-tokend-keystore" .Release.Name)) -}}
{{- $allConfigMaps := list (printf "%s-gateway-bootstrap" .Release.Name) -}}
{{- if .Values.bootstrap.backend -}}
{{- $allConfigMaps = append $allConfigMaps (.Values.backendSeedConfigMap | default (printf "%s-backend-seed" .Release.Name)) -}}
{{- end -}}
{{- if ne .Values.securityAdaptersConfig "" -}}
{{- $allConfigMaps = append $allConfigMaps (.Values.opaPolicyConfigMap | default (printf "%s-opa-policy" .Release.Name)) -}}
{{- end -}}
{{- $allClaims := list -}}
{{- /* Reserve each StatefulSet's generated PVC name even when the current
install uses an explicit claim. A prior install's PVC can outlive the release. */ -}}
{{- $claimOwners := dict -}}
{{- range $suffix := $suffixes -}}
{{- $_ := set $claimOwners (printf "state-%s-%s-0" $.Release.Name $suffix) $suffix -}}
{{- end -}}
{{- $_ := set $claimOwners (printf "receipt-ledger-state-%s-processor-0" .Release.Name) "receipt-ledger" -}}
{{- range $suffix := $suffixes -}}
{{- $allSecrets = append $allSecrets (get $.Values.identitySecrets $suffix | default (printf "%s-%s-identity" $.Release.Name $suffix)) -}}
{{- $allConfigMaps = append $allConfigMaps (get $.Values.configMaps $suffix | default (printf "%s-%s-config" $.Release.Name $suffix)) -}}
{{- with (get $.Values.existingClaims $suffix) -}}
{{- $owner := get $claimOwners . -}}
{{- if and $owner (ne $owner $suffix) }}{{ fail (printf "existingClaims.%s cannot adopt PVC %s generated for %s" $suffix . $owner) }}{{ end -}}
{{- $allClaims = append $allClaims . -}}
{{- end -}}
{{- end -}}
{{- with (get .Values.existingClaims "receipt-ledger") -}}
{{- $owner := get $claimOwners . -}}
{{- if and $owner (ne $owner "receipt-ledger") }}{{ fail (printf "existingClaims.receipt-ledger cannot adopt PVC %s generated for %s" . $owner) }}{{ end -}}
{{- $allClaims = append $allClaims . -}}
{{- end -}}
{{- if ne (len (uniq $allSecrets)) (len $allSecrets) }}{{ fail "set distinct Secrets across all roles, backend credential, and token key store" }}{{ end -}}
{{- if ne (len (uniq $allConfigMaps)) (len $allConfigMaps) }}{{ fail "set distinct ConfigMaps across all roles" }}{{ end -}}
{{- if ne (len (uniq $allClaims)) (len $allClaims) }}{{ fail "set distinct existingClaims PVCs across all roles" }}{{ end -}}
{{- $ids := concat (list .Values.identities.agent .Values.identities.gateway .Values.identities.processor .Values.identities.envoyClient .Values.identities.connector .Values.identities.tokenService .Values.identities.revocation) .Values.identities.wal -}}
{{- $infraIds := concat (list .Values.identities.gateway .Values.identities.processor .Values.identities.envoyClient .Values.identities.connector .Values.identities.tokenService .Values.identities.revocation) .Values.identities.wal -}}
{{- if or (ne (len .Values.identities.wal) 3) (ne (len (uniq $ids)) 10) }}{{ fail "set distinct SPIFFE IDs for all roles, including the envoy client and three WAL replicas" }}{{ end -}}
{{- range $ids }}{{ if not (hasPrefix (printf "spiffe://%s/" $.Values.trustDomain) .) }}{{ fail "identity is outside trustDomain" }}{{ end }}{{ end -}}
{{- $walReader := .Values.walReader | default dict -}}
{{- range $name, $selector := dict "client" .Values.client "tokenEntry" .Values.tokenEntry "walReader" $walReader -}}
{{- if ne (empty $selector.podLabels) (empty $selector.namespaceLabels) }}{{ fail (printf "set both %s namespaceLabels and podLabels to admit callers" $name) }}{{ end -}}
{{- if and (not $.Values.evaluationAdapters) (not (empty $selector.namespaceLabels)) -}}
{{- /* Only kubernetes.io/metadata.name is set by the API server and cannot be
relabelled, so it is the only namespace label that names one namespace. */ -}}
{{- $namespace := get $selector.namespaceLabels "kubernetes.io/metadata.name" -}}
{{- if or (not (kindIs "string" $namespace)) (empty $namespace) }}{{ fail (printf "%s namespaceLabels must name the caller namespace with kubernetes.io/metadata.name unless evaluationAdapters=true" $name) }}{{ end -}}
{{- if eq $namespace $.Release.Namespace }}{{ fail (printf "%s namespaceLabels must not select the release namespace" $name) }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if and (not .Values.evaluationAdapters) (not (empty .Values.client.namespaceLabels)) (not (empty .Values.tokenEntry.namespaceLabels)) (eq (get .Values.client.namespaceLabels "kubernetes.io/metadata.name") (get .Values.tokenEntry.namespaceLabels "kubernetes.io/metadata.name")) }}{{ fail "client and tokenEntry must select distinct namespaces" }}{{ end -}}
{{- /* Whoever creates Pods in a namespace chooses their labels, so a WAL reader
needs a namespace that admits no gateway client and no edge initiator. */ -}}
{{- if and (not .Values.evaluationAdapters) (not (empty $walReader.namespaceLabels)) -}}
{{- range $name, $selector := dict "client" .Values.client "tokenEntry" .Values.tokenEntry -}}
{{- if eq (get $walReader.namespaceLabels "kubernetes.io/metadata.name") (get $selector.namespaceLabels "kubernetes.io/metadata.name") }}{{ fail (printf "walReader and %s must select distinct namespaces" $name) }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if or .Values.bootstrap.backend .Values.bootstrap.revocation -}}
{{- if or (kindIs "invalid" .Values.bootstrap.notAfter) (le (int64 .Values.bootstrap.notAfter) 0) }}{{ fail "bootstrap.notAfter (positive Unix-millisecond timestamp) is required whenever bootstrap.backend or bootstrap.revocation is true" }}{{ end -}}
{{- end -}}
{{- $gc := .Values.grantCounter | default dict -}}
{{- if eq ($gc.mode | default "") "postgres" -}}
{{- $pgCfg := $gc.postgresConfig | default "" -}}
{{- if or (empty $pgCfg) (not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]*$" $pgCfg)) }}{{ fail "grantCounter.postgresConfig must be a non-hidden regular file name when grantCounter.mode=postgres" }}{{ end -}}
{{- end -}}
{{- $av := .Values.approvalVerifier | default dict -}}
{{- $td := (.Values.tokend | default dict).approvalDesk | default dict -}}
{{- $allowProcIntake := $td.allowProcessorIntake | default false -}}
{{- $tdIntake := $td.intakeCallers | default dict -}}
{{- $tdIntakeNs := $tdIntake.namespaceLabels | default dict -}}
{{- $tdCeremony := $td.ceremonyCallers | default dict -}}
{{- $tdCeremonyNs := $tdCeremony.namespaceLabels | default dict -}}
{{- if $td.enabled -}}
{{- $tdPort := int ($td.port | default 8444) -}}
{{- if or (lt $tdPort 1024) (gt $tdPort 65535) (eq $tdPort 8443) }}{{ fail "tokend.approvalDesk.port must be in 1024..65535 and distinct from token port 8443" }}{{ end -}}
{{- $tdSecret := $td.codeMasterSecret | default (printf "%s-tokend-approval-code-master" .Release.Name) -}}
{{- if has $tdSecret $allSecrets }}{{ fail "tokend.approvalDesk.codeMasterSecret must be distinct from all other Secrets" }}{{ end -}}
{{- $allSecrets = append $allSecrets $tdSecret -}}
{{- $notifier := (.Values.externalDependencies | default dict).notifier | default dict -}}
{{- if or (empty $notifier.namespaceLabels) (empty $notifier.podLabels) (empty $notifier.port) }}{{ fail "tokend.approvalDesk requires externalDependencies.notifier namespaceLabels, podLabels and port" }}{{ end -}}
{{- $tdIntakePods := $tdIntake.podLabels | default dict -}}
{{- if ne (empty $tdIntakeNs) (empty $tdIntakePods) }}{{ fail "set both tokend.approvalDesk.intakeCallers.namespaceLabels and podLabels" }}{{ end -}}
{{- if and (not $allowProcIntake) (empty $tdIntakeNs) }}{{ fail "tokend.approvalDesk requires allowProcessorIntake=true or non-empty intakeCallers" }}{{ end -}}
{{- $tdCeremonyPods := $tdCeremony.podLabels | default dict -}}
{{- if ne (empty $tdCeremonyNs) (empty $tdCeremonyPods) }}{{ fail "set both tokend.approvalDesk.ceremonyCallers.namespaceLabels and podLabels" }}{{ end -}}
{{- if and (not (and ($av.enabled | default false) ($av.useTokendDesk | default false))) (empty $tdCeremonyNs) }}{{ fail "tokend.approvalDesk requires approvalVerifier.useTokendDesk=true (with approvalVerifier.enabled=true) or non-empty ceremonyCallers" }}{{ end -}}
{{- if not .Values.evaluationAdapters -}}
{{- /* Pod labels are mutable and NetworkPolicy rules are additive. A Desk
caller namespace must not also be allowed to reach the gateway, token listener,
or WAL reader. */ -}}
{{- $reserved := list .Release.Namespace (get .Values.client.namespaceLabels "kubernetes.io/metadata.name") (get .Values.tokenEntry.namespaceLabels "kubernetes.io/metadata.name") (get ($walReader.namespaceLabels | default dict) "kubernetes.io/metadata.name") -}}
{{- range $role, $labels := dict "intakeCallers" $tdIntakeNs "ceremonyCallers" $tdCeremonyNs -}}
{{- if $labels -}}
{{- $ns := get $labels "kubernetes.io/metadata.name" -}}
{{- if or (not (kindIs "string" $ns)) (empty $ns) }}{{ fail (printf "tokend.approvalDesk.%s.namespaceLabels must name the caller namespace with kubernetes.io/metadata.name unless evaluationAdapters=true" $role) }}{{ end -}}
{{- if has $ns $reserved }}{{ fail "tokend.approvalDesk intakeCallers, ceremonyCallers, client, tokenEntry, walReader and the release must have distinct namespaces" }}{{ end -}}
{{- $reserved = append $reserved $ns -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $av.enabled -}}
{{- $avImg := $av.image | default "" -}}
{{- if or (not (regexMatch "^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$" $avImg)) (hasSuffix (repeat 64 "0") $avImg) }}{{ fail "approvalVerifier.image must be a non-zero repository@sha256 digest when approvalVerifier.enabled=true" }}{{ end -}}
{{- $avId := $av.spiffeId | default "" -}}
{{- if or (empty $avId) (not (hasPrefix (printf "spiffe://%s/" .Values.trustDomain) $avId)) }}{{ fail "approvalVerifier.spiffeId must be inside trustDomain when approvalVerifier.enabled=true" }}{{ end -}}
{{- if has $avId $ids }}{{ fail "approvalVerifier.spiffeId must be distinct from all other role SPIFFE IDs" }}{{ end -}}
{{- $ids = append $ids $avId -}}
{{- $infraIds = append $infraIds $avId -}}
{{- $avSecret := $av.identitySecret | default (printf "%s-approval-verifier-identity" .Release.Name) -}}
{{- $originSecret := $av.originSecret | default (printf "%s-approval-verifier-origin" .Release.Name) -}}
{{- $avOrigin := $av.origin | default "" -}}
{{- if or (empty $avOrigin) (not (regexMatch "^https://[a-z0-9]([-a-z0-9.]*[a-z0-9])?(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$" $avOrigin)) }}{{ fail "approvalVerifier.origin requires a valid HTTPS relying-party origin" }}{{ end -}}
{{- $avPort := int ($av.port | default 8443) -}}
{{- if or (lt $avPort 1024) (gt $avPort 65535) }}{{ fail "approvalVerifier.port must be in 1024..65535" }}{{ end -}}
{{- $desk := .Values.externalDependencies.approvalDesk | default dict -}}
{{- if ($av.useTokendDesk | default false) -}}
{{- if not ($td.enabled | default false) }}{{ fail "approvalVerifier.useTokendDesk requires tokend.approvalDesk.enabled=true" }}{{ end -}}
{{- if or (not (empty ($av.deskService | default ""))) (not (empty ($av.deskSpiffeId | default ""))) (not (empty ($desk.namespaceLabels | default dict))) (not (empty ($desk.podLabels | default dict))) }}{{ fail "approvalVerifier.useTokendDesk cannot be combined with deskService, deskSpiffeId, or externalDependencies.approvalDesk" }}{{ end -}}
{{- else -}}
{{- $ns := get ($desk.namespaceLabels | default dict) "kubernetes.io/metadata.name" | default "" -}}
{{- $deskSvc := $av.deskService | default "" -}}
{{- if or (empty $deskSvc) (gt (len $deskSvc) 63) (not (regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" $deskSvc)) (empty $desk.podLabels) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $ns)) (eq $ns .Release.Namespace) }}{{ fail "select a remote Desk service and its pods in a separate namespace" }}{{ end -}}
{{- $deskId := $av.deskSpiffeId | default "" -}}
{{- if or (has $deskId $ids) (not (hasPrefix (printf "spiffe://%s/" .Values.trustDomain) $deskId)) }}{{ fail "approvalVerifier.deskSpiffeId must be a distinct SPIFFE ID inside trustDomain" }}{{ end -}}
{{- $ids = append $ids $deskId -}}
{{- $infraIds = append $infraIds $deskId -}}
{{- end -}}
{{- if has $avSecret $allSecrets }}{{ fail "approvalVerifier.identitySecret must be distinct from all other Secrets" }}{{ end -}}
{{- if or (has $originSecret $allSecrets) (eq $avSecret $originSecret) }}{{ fail "approvalVerifier.originSecret must be distinct from all other Secrets" }}{{ end -}}
{{- $allSecrets = concat $allSecrets (list $avSecret $originSecret) -}}
{{- $avIng := $av.ingress | default dict -}}
{{- if ne (empty ($avIng.podLabels | default dict)) (empty ($avIng.namespaceLabels | default dict)) }}{{ fail "set both approvalVerifier.ingress.namespaceLabels and podLabels" }}{{ end -}}
{{- if and (not .Values.evaluationAdapters) (not (empty ($avIng.namespaceLabels | default dict))) -}}
{{- $avNs := get $avIng.namespaceLabels "kubernetes.io/metadata.name" -}}
{{- if or (not (kindIs "string" $avNs)) (empty $avNs) }}{{ fail "approvalVerifier.ingress.namespaceLabels must name the caller namespace with kubernetes.io/metadata.name unless evaluationAdapters=true" }}{{ end -}}
{{- $avReserved := list .Release.Namespace (get .Values.client.namespaceLabels "kubernetes.io/metadata.name") (get .Values.tokenEntry.namespaceLabels "kubernetes.io/metadata.name") (get ($walReader.namespaceLabels | default dict) "kubernetes.io/metadata.name") (get $tdIntakeNs "kubernetes.io/metadata.name") (get $tdCeremonyNs "kubernetes.io/metadata.name") -}}
{{- if has $avNs $avReserved }}{{ fail "approvalVerifier.ingress.namespaceLabels must select a distinct namespace from the release, client, tokenEntry, walReader and approvalDesk callers" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- $rec := .Values.reconciler | default dict -}}
{{- if $rec.enabled -}}
{{- $recId := $rec.spiffeId | default "" -}}
{{- if or (empty $recId) (not (hasPrefix (printf "spiffe://%s/" .Values.trustDomain) $recId)) }}{{ fail "reconciler.spiffeId must be inside trustDomain when reconciler.enabled=true" }}{{ end -}}
{{- if has $recId $ids }}{{ fail "reconciler.spiffeId must be distinct from all other role SPIFFE IDs" }}{{ end -}}
{{- $ids = append $ids $recId -}}
{{- $infraIds = append $infraIds $recId -}}
{{- $recSecret := $rec.identitySecret | default (printf "%s-reconciler-identity" .Release.Name) -}}
{{- $recKeySecret := $rec.checkpointKeySecret | default (printf "%s-reconciler-checkpoint-key" .Release.Name) -}}
{{- $recCm := $rec.configMap | default (printf "%s-reconciler-config" .Release.Name) -}}
{{- if or (has $recSecret $allSecrets) (has $recKeySecret $allSecrets) (eq $recSecret $recKeySecret) }}{{ fail "reconciler Secrets must be distinct from each other and all other Secrets" }}{{ end -}}
{{- if has $recCm $allConfigMaps }}{{ fail "reconciler.configMap must be distinct from all other ConfigMaps" }}{{ end -}}
{{- $allSecrets = concat $allSecrets (list $recSecret $recKeySecret) -}}
{{- $allConfigMaps = append $allConfigMaps $recCm -}}
{{- range $claimKey, $claimVal := dict "witnessClaim" ($rec.witnessClaim | default "") "checkpointStoreClaim" ($rec.checkpointStoreClaim | default "") "outputClaim" ($rec.outputClaim | default "") "receiptStreamClaim" ($rec.receiptStreamClaim | default "") -}}
{{- if empty $claimVal }}{{ fail (printf "reconciler.%s is required when reconciler.enabled=true" $claimKey) }}{{ end -}}
{{- $owner := get $claimOwners $claimVal -}}
{{- if $owner }}{{ fail (printf "reconciler.%s cannot adopt PVC %s generated for %s" $claimKey $claimVal $owner) }}{{ end -}}
{{- if has $claimVal $allClaims }}{{ fail (printf "reconciler.%s must be distinct from all other PVCs" $claimKey) }}{{ end -}}
{{- $allClaims = append $allClaims $claimVal -}}
{{- end -}}
{{- end -}}
{{- $proc := .Values.processor | default dict -}}
{{- $wa := $proc.writeAuthority | default dict -}}
{{- if $wa.enabled -}}
{{- if and (not .Values.evaluationAdapters) (eq .Values.securityAdaptersConfig "") }}{{ fail "processor.writeAuthority requires armed securityAdaptersConfig" }}{{ end -}}
{{- if and (not .Values.evaluationAdapters) (not (has ($gc.mode | default "") (list "dir" "postgres"))) }}{{ fail "processor.writeAuthority requires durable grantCounter.mode (dir or postgres)" }}{{ end -}}
{{- if not ($td.enabled | default false) }}{{ fail "processor.writeAuthority requires tokend.approvalDesk.enabled=true" }}{{ end -}}
{{- if not $allowProcIntake }}{{ fail "processor.writeAuthority requires tokend.approvalDesk.allowProcessorIntake=true" }}{{ end -}}
{{- $waPort := int ($wa.port | default 9444) -}}
{{- if or (lt $waPort 1024) (gt $waPort 65535) (eq $waPort 9443) }}{{ fail "processor.writeAuthority.port must be in 1024..65535 and distinct from processor port 9443" }}{{ end -}}
{{- $waOrigin := $wa.approvalOrigin | default "" -}}
{{- if or (empty $waOrigin) (not (regexMatch "^https://[a-z0-9]([-a-z0-9.]*[a-z0-9])?(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$" $waOrigin)) }}{{ fail "processor.writeAuthority.approvalOrigin requires the HTTPS relying-party origin" }}{{ end -}}
{{- $waRpId := $wa.approvalRpId | default "" -}}
{{- if or (empty $waRpId) (not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" $waRpId)) }}{{ fail "processor.writeAuthority.approvalRpId requires the relying-party host" }}{{ end -}}
{{- $waHost := trimPrefix "https://" $waOrigin | splitList ":" | first -}}
{{- if ne $waHost $waRpId }}{{ fail "processor.writeAuthority.approvalRpId must match the host of processor.writeAuthority.approvalOrigin" }}{{ end -}}
{{- if and ($av.enabled | default false) ($av.useTokendDesk | default false) (ne $waOrigin ($av.origin | default "")) }}{{ fail "processor.writeAuthority.approvalOrigin must match approvalVerifier.origin when using tokend.approvalDesk" }}{{ end -}}
{{- $tgIds := $wa.taskGrantSpiffeIds | default list -}}
{{- $wcIds := $wa.writeCeremonySpiffeIds | default list -}}
{{- if empty $tgIds }}{{ fail "processor.writeAuthority.taskGrantSpiffeIds must contain at least one SPIFFE ID" }}{{ end -}}
{{- if empty $wcIds }}{{ fail "processor.writeAuthority.writeCeremonySpiffeIds must contain at least one SPIFFE ID" }}{{ end -}}
{{- if ne (len (uniq $tgIds)) (len $tgIds) }}{{ fail "processor.writeAuthority.taskGrantSpiffeIds must not contain duplicate SPIFFE IDs" }}{{ end -}}
{{- if ne (len (uniq $wcIds)) (len $wcIds) }}{{ fail "processor.writeAuthority.writeCeremonySpiffeIds must not contain duplicate SPIFFE IDs" }}{{ end -}}
{{- range $tgId := $tgIds -}}
{{- if not (hasPrefix (printf "spiffe://%s/" $.Values.trustDomain) $tgId) }}{{ fail "processor.writeAuthority.taskGrantSpiffeIds entry is outside trustDomain" }}{{ end -}}
{{- if has $tgId $ids }}{{ fail "processor.writeAuthority.taskGrantSpiffeIds must be distinct from all core role and agent SPIFFE IDs" }}{{ end -}}
{{- end -}}
{{- range $wcId := $wcIds -}}
{{- if not (hasPrefix (printf "spiffe://%s/" $.Values.trustDomain) $wcId) }}{{ fail "processor.writeAuthority.writeCeremonySpiffeIds entry is outside trustDomain" }}{{ end -}}
{{- if has $wcId $infraIds }}{{ fail "processor.writeAuthority.writeCeremonySpiffeIds must not name an infrastructure role SPIFFE ID" }}{{ end -}}
{{- if has $wcId $tgIds }}{{ fail "processor.writeAuthority.taskGrantSpiffeIds and writeCeremonySpiffeIds must be disjoint" }}{{ end -}}
{{- end -}}
{{- $waTg := $wa.taskGrantCallers | default dict -}}
{{- $waTgNs := $waTg.namespaceLabels | default dict -}}
{{- $waTgPods := $waTg.podLabels | default dict -}}
{{- if or (empty $waTgNs) (empty $waTgPods) }}{{ fail "processor.writeAuthority requires non-empty taskGrantCallers namespaceLabels and podLabels" }}{{ end -}}
{{- $waWc := $wa.writeCeremonyCallers | default dict -}}
{{- $waWcNs := $waWc.namespaceLabels | default dict -}}
{{- $waWcPods := $waWc.podLabels | default dict -}}
{{- if or (empty $waWcNs) (empty $waWcPods) }}{{ fail "processor.writeAuthority requires non-empty writeCeremonyCallers namespaceLabels and podLabels" }}{{ end -}}
{{- if not .Values.evaluationAdapters -}}
{{- $avIngNs := get (($av.ingress | default dict).namespaceLabels | default dict) "kubernetes.io/metadata.name" -}}
{{- $waReserved := list .Release.Namespace (get .Values.tokenEntry.namespaceLabels "kubernetes.io/metadata.name") (get ($walReader.namespaceLabels | default dict) "kubernetes.io/metadata.name") (get $tdIntakeNs "kubernetes.io/metadata.name") (get $tdCeremonyNs "kubernetes.io/metadata.name") -}}
{{- if and ($av.enabled | default false) (not (empty $avIngNs)) }}{{- $waReserved = append $waReserved $avIngNs -}}{{- end -}}
{{- $waTgNsName := get $waTgNs "kubernetes.io/metadata.name" -}}
{{- if or (not (kindIs "string" $waTgNsName)) (empty $waTgNsName) }}{{ fail "processor.writeAuthority.taskGrantCallers.namespaceLabels must name the caller namespace with kubernetes.io/metadata.name" }}{{ end -}}
{{- if or (has $waTgNsName $waReserved) (eq $waTgNsName (get .Values.client.namespaceLabels "kubernetes.io/metadata.name")) }}{{ fail "processor.writeAuthority.taskGrantCallers must select a distinct namespace from the release, client, tokenEntry, walReader, approvalVerifier.ingress and approvalDesk callers" }}{{ end -}}
{{- $waWcNsName := get $waWcNs "kubernetes.io/metadata.name" -}}
{{- if or (not (kindIs "string" $waWcNsName)) (empty $waWcNsName) }}{{ fail "processor.writeAuthority.writeCeremonyCallers.namespaceLabels must name the caller namespace with kubernetes.io/metadata.name" }}{{ end -}}
{{- /* The ceremony caller is the agent, which is also a gateway client.
     It may share the client namespace. Task-grant issuers may not. */ -}}
{{- if has $waWcNsName $waReserved }}{{ fail "processor.writeAuthority.writeCeremonyCallers must select a distinct namespace from the release, tokenEntry, walReader, approvalVerifier.ingress and approvalDesk callers" }}{{ end -}}
{{- if eq $waTgNsName $waWcNsName }}{{ fail "processor.writeAuthority.taskGrantCallers and writeCeremonyCallers must select distinct namespaces" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- $ext := .Values.externalDependencies | default dict -}}
{{- range $depName, $dep := $ext -}}
{{- $nsLabels := $dep.namespaceLabels | default dict -}}
{{- $podLabels := $dep.podLabels | default dict -}}
{{- if ne (empty $nsLabels) (empty $podLabels) }}{{ fail (printf "set both externalDependencies.%s.namespaceLabels and podLabels" $depName) }}{{ end -}}
{{- if and (hasKey $dep "port") (not (kindIs "invalid" $dep.port)) -}}
{{- $depPort := int $dep.port -}}
{{- if or (lt $depPort 1) (gt $depPort 65535) }}{{ fail (printf "externalDependencies.%s.port must be in 1..65535" $depName) }}{{ end -}}
{{- end -}}
{{- if and (not $.Values.evaluationAdapters) (not (empty $nsLabels)) -}}
{{- $depNs := get $nsLabels "kubernetes.io/metadata.name" -}}
{{- if or (not (kindIs "string" $depNs)) (empty $depNs) }}{{ fail (printf "externalDependencies.%s.namespaceLabels must set kubernetes.io/metadata.name unless evaluationAdapters=true" $depName) }}{{ end -}}
{{- if eq $depNs $.Release.Namespace }}{{ fail (printf "externalDependencies.%s.namespaceLabels must not select the release namespace" $depName) }}{{ end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "tg.lockdown" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: ["ALL"]}
{{- end -}}

{{- define "tg.validateSecuritySidecars" -}}
{{- $s := .Values.securitySidecars | default dict -}}
{{- if ne (.Values.revocationJournalBudget | default "") "" -}}
{{- if not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$" .Values.revocationJournalBudget) }}{{ fail "revocationJournalBudget must be a non-hidden regular file name" }}{{ end -}}
{{- end -}}
{{- if $s.enabled -}}
{{- if or .Values.evaluationAdapters (empty .Values.securityAdaptersConfig) }}{{ fail "securitySidecars requires armed securityAdaptersConfig and evaluationAdapters=false" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$" ($s.opaImage | default "")) }}{{ fail "securitySidecars.opaImage requires a digest-pinned image" }}{{ end -}}
{{- if hasSuffix (repeat 64 "0") $s.opaImage }}{{ fail "securitySidecars.opaImage cannot use the placeholder digest" }}{{ end -}}
{{- range $key := list "opaConfigMap" "ledgerConfigMap" "ledgerSecret" "ledgerDataClaim" "ledgerHeadClaim" -}}
{{- $name := get $s $key | default "" -}}
{{- if or (empty $name) (not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" $name)) }}{{ fail (printf "securitySidecars.%s must name a staged Kubernetes input" $key) }}{{ end -}}
{{- end -}}
{{- if ne $s.opaImage .Values.images.opa }}{{ fail "securitySidecars.opaImage must match the scanned images.opa" }}{{ end -}}
{{- if eq $s.ledgerDataClaim $s.ledgerHeadClaim }}{{ fail "audit ledger data and independently protected head require distinct claims" }}{{ end -}}
{{- $p := .Release.Name -}}
{{- if get .Values.existingClaims "receipt-ledger" }}{{ fail "securitySidecars cannot adopt an existing receipt-ledger claim" }}{{ end -}}
{{- if has (printf "receipt-ledger-state-%s-processor-0" $p) (list $s.ledgerDataClaim $s.ledgerHeadClaim) }}{{ fail "securitySidecars cannot adopt a generated receipt-ledger claim" }}{{ end -}}
{{- range $config := list (printf "%s-gateway-bootstrap" $p) ($.Values.opaPolicyConfigMap | default (printf "%s-opa-policy" $p)) ($.Values.backendSeedConfigMap | default (printf "%s-backend-seed" $p)) -}}
{{- if has $config (list $s.opaConfigMap $s.ledgerConfigMap) }}{{ fail "sidecar configuration must not alias another role" }}{{ end -}}
{{- end -}}
{{- if eq $s.opaConfigMap $s.ledgerConfigMap }}{{ fail "OPA and ledger require separate configuration maps" }}{{ end -}}
{{- range $role := list "processor" "connector" "tokend" "revocation" "wal-0" "wal-1" "wal-2" -}}
{{- $generated := printf "state-%s-%s-0" $p $role -}}
{{- if or (eq $s.ledgerDataClaim $generated) (eq $s.ledgerHeadClaim $generated) }}{{ fail "ledger claims must not reuse retained workload volumes" }}{{ end -}}
{{- $claim := get $.Values.existingClaims $role | default (printf "state-%s-%s-0" $p $role) -}}
{{- if or (eq $s.ledgerDataClaim $claim) (eq $s.ledgerHeadClaim $claim) }}{{ fail "ledger state and head claims must not alias another workload's state" }}{{ end -}}
{{- $config := get $.Values.configMaps $role | default (printf "%s-%s-config" $p $role) -}}
{{- if or (eq $s.opaConfigMap $config) (eq $s.ledgerConfigMap $config) }}{{ fail "security sidecar configuration must not alias another workload" }}{{ end -}}
{{- $identity := get $.Values.identitySecrets $role | default (printf "%s-%s-identity" $p $role) -}}
{{- if eq $s.ledgerSecret $identity }}{{ fail "ledger secrets must not alias another workload's identity" }}{{ end -}}
{{- end -}}
{{- $keystore := .Values.tokenKeyStoreSecret | default (printf "%s-tokend-keystore" $p) -}}
{{- if eq $s.ledgerSecret $keystore }}{{ fail "ledger secrets must not alias the token key store" }}{{ end -}}
{{- $gateway := get .Values.identitySecrets "gateway" | default (printf "%s-gateway-identity" $p) -}}
{{- $envoy := .Values.envoyClientSecret | default (printf "%s-envoy-client-identity" $p) -}}
{{- $backend := .Values.backendCredentialSecret | default (printf "%s-backend-credential" $p) -}}
{{- range $secret := list $gateway $envoy $backend -}}
{{- if eq $s.ledgerSecret $secret }}{{ fail "ledger secrets must not alias gateway, Envoy or backend credentials" }}{{ end -}}
{{- end -}}
{{- range $role, $secret := .Values.identitySecrets -}}
{{- if eq $s.ledgerSecret $secret }}{{ fail "ledger secrets must not alias any workload identity" }}{{ end -}}
{{- end -}}
{{- $rec := .Values.reconciler | default dict -}}
{{- if $rec.enabled -}}
{{- range $key := list "witnessClaim" "checkpointStoreClaim" "outputClaim" "receiptStreamClaim" -}}
{{- $claim := get $rec $key | default "" -}}
{{- if or (eq $s.ledgerDataClaim $claim) (eq $s.ledgerHeadClaim $claim) }}{{ fail "ledger data and head claims must be distinct from every reconciler claim" }}{{ end -}}
{{- end -}}
{{- $identity := $rec.identitySecret | default (printf "%s-reconciler-identity" $p) -}}
{{- $checkpoint := $rec.checkpointKeySecret | default (printf "%s-reconciler-checkpoint-key" $p) -}}
{{- if or (eq $s.ledgerSecret $identity) (eq $s.ledgerSecret $checkpoint) }}{{ fail "ledger secrets must not alias reconciler identity or checkpoint custody" }}{{ end -}}
{{- $config := $rec.configMap | default (printf "%s-reconciler-config" $p) -}}
{{- if or (eq $s.opaConfigMap $config) (eq $s.ledgerConfigMap $config) }}{{ fail "security sidecar configuration must not alias the reconciler" }}{{ end -}}
{{- end -}}
{{- $av := .Values.approvalVerifier | default dict -}}
{{- if $av.enabled -}}
{{- $identity := $av.identitySecret | default (printf "%s-approval-verifier-identity" $p) -}}
{{- $origin := $av.originSecret | default (printf "%s-approval-verifier-origin" $p) -}}
{{- if or (eq $s.ledgerSecret $identity) (eq $s.ledgerSecret $origin) }}{{ fail "ledger secrets must not alias approval verifier identity or origin custody" }}{{ end -}}
{{- end -}}
{{- $desk := (.Values.tokend | default dict).approvalDesk | default dict -}}
{{- if $desk.enabled -}}
{{- $master := $desk.codeMasterSecret | default (printf "%s-tokend-approval-code-master" $p) -}}
{{- if eq $s.ledgerSecret $master }}{{ fail "ledger secrets must not alias approval code-master custody" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "tg.roleArgs" -}}
{{- $v := .root.Values -}}
{{- $p := .root.Release.Name -}}
{{- $i := "/run/tatarus/identity" -}}
{{- $c := "/run/tatarus/config" -}}
{{- if eq .component "processor" -}}
{{- $key := "--node-key" -}}
{{- $source := printf "%s/node.key" $i -}}
{{- if ne $v.processorWalPkcs11Config "" -}}
{{- if not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$" $v.processorWalPkcs11Config) -}}
{{- fail "processorWalPkcs11Config must be a regular file name without path separators" -}}
{{- end -}}
{{- $key = "--node-pkcs11" -}}
{{- $source = printf "%s/%s" $c $v.processorWalPkcs11Config -}}
{{- end -}}
{{- $args := list "serve"
    "--listen" "0.0.0.0:9443"
    "--certificate-chain" (printf "%s/tls.crt" $i)
    "--private-key" (printf "%s/tls.key" $i)
    "--envoy-client-certificate-chain" "/run/tatarus/envoy-client/tls.crt"
    "--envoy-client-private-key" "/run/tatarus/envoy-client/tls.key"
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
    $key $source
    "--node-chain" (printf "%s/node-chain.json" $c)
    "--message-timeout-ms" "5000"
    "--wal-deadline-ms" "500"
    "--inventory-deadline-ms" "1000"
    "--exchange-deadline-ms" "1000"
    "--wal-quorum" "2"
    "--wal-access-version" (printf "%d" (int $v.walAccess.version))
    "--wal-access-sha256" $v.walAccess.sha256 -}}
{{- if $v.refreshWorkingCertificates -}}
{{- $args = append $args "--refresh-working-certificates" -}}
{{- end -}}
{{- if ne $v.securityAdaptersConfig "" -}}
{{- $args = concat $args (list "--security-adapters" (printf "%s/%s" $c $v.securityAdaptersConfig) "--accounting-dir" "/var/lib/tatarus/private/accounting") -}}
{{- else -}}
{{- $args = concat $args (list "--evaluation-adapters") -}}
{{- if $v.testEnvironmentPublicationCheck -}}
{{- $args = append $args "--test-environment-publication-check" -}}
{{- end -}}
{{- end -}}
{{- if ne ($v.revocationJournalBudget | default "") "" -}}
{{- $args = concat $args (list "--revocation-journal-budget" (printf "%s/%s" $c $v.revocationJournalBudget)) -}}
{{- end -}}
{{- $gc := $v.grantCounter | default dict -}}
{{- if eq ($gc.mode | default "") "dir" -}}
{{- $args = concat $args (list "--grant-counter-dir" "/var/lib/tatarus/private/grant-counters") -}}
{{- else if eq ($gc.mode | default "") "postgres" -}}
{{- $args = concat $args (list "--grant-counter-postgres" (printf "%s/%s" $c $gc.postgresConfig)) -}}
{{- end -}}
{{- $wa := ($v.processor | default dict).writeAuthority | default dict -}}
{{- if $wa.enabled -}}
{{- $td := ($v.tokend | default dict).approvalDesk | default dict -}}
{{- $tdPort := int ($td.port | default 8444) -}}
{{- $waPort := int ($wa.port | default 9444) -}}
{{- $args = concat $args (list
    "--write-authority-listen" (printf "0.0.0.0:%d" $waPort)
    "--approval-desk-address" (printf "%s-tokend:%d" $p $tdPort)
    "--approval-origin" $wa.approvalOrigin
    "--approval-rp-id" $wa.approvalRpId) -}}
{{- range $id := ($wa.taskGrantSpiffeIds | default list) -}}
{{- $args = concat $args (list "--task-grant-caller" $id) -}}
{{- end -}}
{{- range $id := ($wa.writeCeremonySpiffeIds | default list) -}}
{{- $args = concat $args (list "--write-ceremony-caller" $id) -}}
{{- end -}}
{{- end -}}
{{- range $n, $id := $v.identities.wal }}{{ $args = concat $args (list "--wal-replica" (printf "%s-wal-%d:8443=%s" $p $n $id)) }}{{ end -}}
{{ toJson $args }}
{{- else if eq .component "connector" -}}
{{- $args := list "serve"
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
    "--backend-uid" "10013" -}}
{{- if eq $v.testEnvironmentDelegationCheck true -}}
{{- $args = append $args "--test-environment-delegation-check" -}}
{{- end -}}
{{- if $v.refreshWorkingCertificates -}}
{{- $args = concat $args (list "--token-service-address" (printf "%s-tokend:8443" $p)) -}}
{{- end -}}
{{ toJson $args }}
{{- else if eq .component "tokend" -}}
{{- $td := ($v.tokend | default dict).approvalDesk | default dict -}}
{{- $args := list "serve" "--config" (printf "%s/tokend.json" $c) "--expected-token-port" "8443" -}}
{{- if $td.enabled -}}
{{- $args = concat $args (list "--expected-desk-port" (toString (int ($td.port | default 8444)))) -}}
{{- end -}}
{{ toJson $args }}
{{- else if eq .component "revocation" -}}
{{- $args := list "serve" "--dir" "/var/lib/tatarus/private/operator" "--journal" "/var/lib/tatarus/private/journal" "--cluster" $v.revocationCluster "--key" (printf "%s/entry.key" $i) "--freshness-key" (printf "%s/freshness.key" $i) "--network-config" (printf "%s/network.json" $c) -}}
{{- if ne ($v.revocationJournalBudget | default "") "" -}}
{{- $args = concat $args (list "--journal-budget" (printf "%s/%s" $c $v.revocationJournalBudget)) -}}
{{- end -}}
{{- if eq $v.revocationDrillTiming true -}}
{{- $args = append $args "--drill-timing" -}}
{{- end -}}
{{ toJson $args }}
{{- else -}}
{{ toJson (list "serve" "--config" (printf "%s/%s.json" $c .component)) }}
{{- end -}}
{{- end -}}
