{{- define "tirocrypt.fullname" -}}
{{- printf "%s-vault" .Release.Name -}}
{{- end -}}

{{- define "tirocrypt.image" -}}
{{- $repo := required "Set image.repository to the engine image repository" .Values.image.repository -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- $tag := default (printf "v%s" .Chart.AppVersion) .Values.image.tag -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end -}}

{{- define "tirocrypt.pkcs11Image" -}}
{{- $repo := trim (required "Set seal.pkcs11.image.repository when seal.type=pkcs11_uds" .Values.seal.pkcs11.image.repository) -}}
{{- if not $repo -}}
{{- fail "seal.pkcs11.image.repository must not be empty when seal.type=pkcs11_uds" -}}
{{- end -}}
{{- $digest := trim (default "" .Values.seal.pkcs11.image.digest) -}}
{{- $tag := trim (default "" .Values.seal.pkcs11.image.tag) -}}
{{- if $digest -}}
{{- printf "%s@%s" $repo $digest -}}
{{- else if $tag -}}
{{- printf "%s:%s" $repo $tag -}}
{{- else -}}
{{- fail "Set seal.pkcs11.image.tag or seal.pkcs11.image.digest explicitly when seal.type=pkcs11_uds" -}}
{{- end -}}
{{- end -}}

{{- define "tirocrypt.isNonNegInt" -}}
{{- if or (kindIs "int" .) (kindIs "int64" .) -}}
  {{- if ge (int64 .) 0 -}}true{{- end -}}
{{- else if kindIs "float64" . -}}
  {{- if and (ge . 0.0) (eq . (floor .)) -}}true{{- end -}}
{{- else if kindIs "string" . -}}
  {{- if regexMatch "^[0-9]+$" . -}}true{{- end -}}
{{- end -}}
{{- end -}}

{{- define "tirocrypt.hasSlotId" -}}
{{- if and (not (kindIs "invalid" .Values.seal.pkcs11.slotId)) (ne (toString .Values.seal.pkcs11.slotId) "") -}}true{{- end -}}
{{- end -}}

{{- define "tirocrypt.pkcs11SlotId" -}}
{{- $s := .Values.seal.pkcs11.slotId -}}
{{- if or (kindIs "int" $s) (kindIs "int64" $s) -}}
  {{- printf "%d" (int64 $s) -}}
{{- else if kindIs "float64" $s -}}
  {{- printf "%.0f" $s -}}
{{- else -}}
  {{- $s | toString | trim -}}
{{- end -}}
{{- end -}}

{{- define "tirocrypt.hasMaxUnavailable" -}}
{{- if and (not (kindIs "invalid" .Values.pdb.maxUnavailable)) (ne (toString .Values.pdb.maxUnavailable) "") -}}true{{- end -}}
{{- end -}}

{{- define "tirocrypt.auditPostgresEnabled" -}}
{{- if kindIs "invalid" .Values.audit.postgres.enabled -}}
  {{- if eq .Values.storage.backend "postgres" -}}true{{- else -}}false{{- end -}}
{{- else if .Values.audit.postgres.enabled -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "tirocrypt.auditJsonFileEnabled" -}}
{{- if kindIs "invalid" .Values.audit.jsonFile.enabled -}}
  {{- if eq .Values.storage.backend "sqlite" -}}true{{- else -}}false{{- end -}}
{{- else if .Values.audit.jsonFile.enabled -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "tirocrypt.auditStdoutEnabled" -}}
{{- if .Values.audit.stdout.enabled -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "tirocrypt.pdbEnabled" -}}
{{- if kindIs "invalid" .Values.pdb.enabled -}}
  {{- if and (include "tirocrypt.isNonNegInt" .Values.replicas) (gt (int64 .Values.replicas) 1) -}}true{{- else -}}false{{- end -}}
{{- else if .Values.pdb.enabled -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "tirocrypt.needsDataVolume" -}}
{{- if or (eq .Values.storage.backend "sqlite") (eq (include "tirocrypt.auditJsonFileEnabled" .) "true") -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "tirocrypt.validate" -}}
{{- $backend := .Values.storage.backend -}}
{{- if not (has $backend (list "sqlite" "postgres")) -}}
  {{- fail (printf "Invalid storage.backend %q: expected sqlite or postgres" $backend) -}}
{{- end -}}

{{- if not (include "tirocrypt.isNonNegInt" .Values.replicas) -}}
  {{- fail (printf "Invalid replicas %v: must be an integer >= 1" .Values.replicas) -}}
{{- end -}}
{{- $replicas := int64 .Values.replicas -}}
{{- if lt $replicas 1 -}}
  {{- fail (printf "Invalid replicas %d: must be >= 1" $replicas) -}}
{{- end -}}
{{- if and (gt $replicas 1) (ne $backend "postgres") -}}
  {{- fail (printf "replicas=%d requires storage.backend=postgres (sqlite is single-node only)" $replicas) -}}
{{- end -}}

{{- if eq $backend "postgres" -}}
  {{- $pgSecretName := trim (default "" .Values.storage.postgres.databaseUrlSecret.name) -}}
  {{- $pgSecretKey := trim (default "" .Values.storage.postgres.databaseUrlSecret.key) -}}
  {{- if not $pgSecretName -}}
    {{- fail "storage.postgres.databaseUrlSecret.name is required when storage.backend=postgres" -}}
  {{- end -}}
  {{- if not $pgSecretKey -}}
    {{- fail "storage.postgres.databaseUrlSecret.key is required when storage.backend=postgres" -}}
  {{- end -}}
  {{- if not (include "tirocrypt.isNonNegInt" .Values.storage.postgres.maxConnections) -}}
    {{- fail (printf "Invalid storage.postgres.maxConnections %v: must be an integer >= 2" .Values.storage.postgres.maxConnections) -}}
  {{- end -}}
  {{- if lt (int64 .Values.storage.postgres.maxConnections) 2 -}}
    {{- fail "storage.postgres.maxConnections must be >= 2 for postgres backend (invalidation listener reserves 1 connection)" -}}
  {{- end -}}
{{- end -}}

{{- $auditPg := eq (include "tirocrypt.auditPostgresEnabled" .) "true" -}}
{{- $auditJson := eq (include "tirocrypt.auditJsonFileEnabled" .) "true" -}}
{{- $auditStdout := eq (include "tirocrypt.auditStdoutEnabled" .) "true" -}}
{{- if and $auditPg (ne $backend "postgres") -}}
  {{- fail "audit.postgres.enabled=true requires storage.backend=postgres" -}}
{{- end -}}
{{- if not (or $auditPg $auditJson $auditStdout) -}}
  {{- fail "At least one audit sink (audit.postgres, audit.jsonFile, or audit.stdout) must be enabled" -}}
{{- end -}}
{{- if and $auditJson (not (trim (default "" .Values.audit.jsonFile.path))) -}}
  {{- fail "audit.jsonFile.path must not be empty when audit.jsonFile.enabled=true" -}}
{{- end -}}

{{- if not (has .Values.antiAffinity (list "soft" "hard" "none")) -}}
  {{- fail (printf "Invalid antiAffinity %q: expected soft, hard, or none" .Values.antiAffinity) -}}
{{- end -}}

{{- $sealType := .Values.seal.type -}}
{{- if not (has $sealType (list "shamir" "http_kms" "pkcs11_uds")) -}}
  {{- fail (printf "Invalid seal.type %q: expected shamir, http_kms, or pkcs11_uds" $sealType) -}}
{{- end -}}

{{- if not (include "tirocrypt.isNonNegInt" .Values.seal.startupRetries) -}}
  {{- fail (printf "Invalid seal.startupRetries %v: must be an integer in 0..=20" .Values.seal.startupRetries) -}}
{{- end -}}
{{- if gt (int64 .Values.seal.startupRetries) 20 -}}
  {{- fail (printf "Invalid seal.startupRetries %d: must be in 0..=20" (int64 .Values.seal.startupRetries)) -}}
{{- end -}}

{{- if not (include "tirocrypt.isNonNegInt" .Values.seal.startupRetryDelaySecs) -}}
  {{- fail (printf "Invalid seal.startupRetryDelaySecs %v: must be an integer in 0..=3600" .Values.seal.startupRetryDelaySecs) -}}
{{- end -}}
{{- if gt (int64 .Values.seal.startupRetryDelaySecs) 3600 -}}
  {{- fail (printf "Invalid seal.startupRetryDelaySecs %d: must be in 0..=3600" (int64 .Values.seal.startupRetryDelaySecs)) -}}
{{- end -}}

{{- if eq $sealType "http_kms" -}}
  {{- $http := .Values.seal.httpKms -}}
  {{- if not (has $http.profile (list "generic" "transit")) -}}
    {{- fail (printf "Invalid seal.httpKms.profile %q: expected generic or transit" $http.profile) -}}
  {{- end -}}
  {{- if not (trim (default "" $http.endpoint)) -}}
    {{- fail "seal.httpKms.endpoint is required when seal.type=http_kms" -}}
  {{- end -}}
  {{- if not (trim (default "" $http.keyId)) -}}
    {{- fail "seal.httpKms.keyId is required when seal.type=http_kms" -}}
  {{- end -}}
  {{- if not (trim (default "" $http.tokenSecret.name)) -}}
    {{- fail "seal.httpKms.tokenSecret.name is required when seal.type=http_kms" -}}
  {{- end -}}
  {{- if not (trim (default "" $http.tokenSecret.key)) -}}
    {{- fail "seal.httpKms.tokenSecret.key is required when seal.type=http_kms" -}}
  {{- end -}}
  {{- if and (trim (default "" $http.caCertSecret.name)) (not (trim (default "" $http.caCertSecret.key))) -}}
    {{- fail "seal.httpKms.caCertSecret.key is required when seal.httpKms.caCertSecret.name is set" -}}
  {{- end -}}
  {{- if not (include "tirocrypt.isNonNegInt" $http.timeoutSecs) -}}
    {{- fail (printf "Invalid seal.httpKms.timeoutSecs %v: must be an integer in 1..=60" $http.timeoutSecs) -}}
  {{- end -}}
  {{- $httpTimeout := int64 $http.timeoutSecs -}}
  {{- if or (lt $httpTimeout 1) (gt $httpTimeout 60) -}}
    {{- fail (printf "Invalid seal.httpKms.timeoutSecs %d: must be in 1..=60" $httpTimeout) -}}
  {{- end -}}
{{- end -}}

{{- if eq $sealType "pkcs11_uds" -}}
  {{- $p11 := .Values.seal.pkcs11 -}}
  {{- $_ := include "tirocrypt.pkcs11Image" . -}}
  {{- if not (trim (default "" $p11.libraryPath)) -}}
    {{- fail "seal.pkcs11.libraryPath is required when seal.type=pkcs11_uds" -}}
  {{- end -}}
  {{- if not (trim (default "" $p11.keyLabel)) -}}
    {{- fail "seal.pkcs11.keyLabel is required when seal.type=pkcs11_uds" -}}
  {{- end -}}
  {{- if not (trim (default "" $p11.pinSecret.name)) -}}
    {{- fail "seal.pkcs11.pinSecret.name is required when seal.type=pkcs11_uds" -}}
  {{- end -}}
  {{- if not (trim (default "" $p11.pinSecret.key)) -}}
    {{- fail "seal.pkcs11.pinSecret.key is required when seal.type=pkcs11_uds" -}}
  {{- end -}}
  {{- if not (has $p11.mechanism (list "aes-gcm" "aes-key-wrap-pad")) -}}
    {{- fail (printf "Invalid seal.pkcs11.mechanism %q: expected aes-gcm or aes-key-wrap-pad" $p11.mechanism) -}}
  {{- end -}}
  {{- if not (include "tirocrypt.isNonNegInt" $p11.timeoutSecs) -}}
    {{- fail (printf "Invalid seal.pkcs11.timeoutSecs %v: must be an integer in 1..=60" $p11.timeoutSecs) -}}
  {{- end -}}
  {{- $p11Timeout := int64 $p11.timeoutSecs -}}
  {{- if or (lt $p11Timeout 1) (gt $p11Timeout 60) -}}
    {{- fail (printf "Invalid seal.pkcs11.timeoutSecs %d: must be in 1..=60" $p11Timeout) -}}
  {{- end -}}
  {{- $hasSlot := eq (include "tirocrypt.hasSlotId" .) "true" -}}
  {{- $hasToken := ne (trim (default "" $p11.tokenLabel)) "" -}}
  {{- if and $hasSlot $hasToken -}}
    {{- fail "Set exactly one of seal.pkcs11.slotId or seal.pkcs11.tokenLabel (both are set)" -}}
  {{- end -}}
  {{- if not (or $hasSlot $hasToken) -}}
    {{- fail "Set exactly one of seal.pkcs11.slotId or seal.pkcs11.tokenLabel (neither is set)" -}}
  {{- end -}}
  {{- if and $hasSlot (not (include "tirocrypt.isNonNegInt" $p11.slotId)) -}}
    {{- fail (printf "Invalid seal.pkcs11.slotId %v: must be a non-negative integer" $p11.slotId) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "tirocrypt.vaultToml" -}}
{{- $auditPg := eq (include "tirocrypt.auditPostgresEnabled" .) "true" -}}
{{- $auditJson := eq (include "tirocrypt.auditJsonFileEnabled" .) "true" -}}
{{- $auditStdout := eq (include "tirocrypt.auditStdoutEnabled" .) "true" -}}
[server]
rest_listen_addr = "0.0.0.0:8200"
grpc_listen_addr = "0.0.0.0:8201"
trusted_proxies = {{ toJson .Values.trustedProxies }}
metrics_enabled = false

[tls]
cert_path = "/tls/tls.crt"
key_path = "/tls/tls.key"

[storage]
backend = {{ .Values.storage.backend | toJson }}
{{- if eq .Values.storage.backend "sqlite" }}
database_url = "sqlite:///data/vault.db"
{{- else }}
max_connections = {{ int64 .Values.storage.postgres.maxConnections }}
{{- end }}

[audit.json_file]
enabled = {{ $auditJson }}
{{- if $auditJson }}
fsync = {{ .Values.audit.jsonFile.fsync }}
path = {{ .Values.audit.jsonFile.path | toJson }}
{{- end }}

[audit.stdout]
enabled = {{ $auditStdout }}

[audit.postgres]
enabled = {{ $auditPg }}

[seal]
type = {{ .Values.seal.type | toJson }}
startup_retries = {{ int64 .Values.seal.startupRetries }}
startup_retry_delay_secs = {{ int64 .Values.seal.startupRetryDelaySecs }}
{{- if eq .Values.seal.type "http_kms" }}
{{- $http := .Values.seal.httpKms }}

[seal.http_kms]
profile = {{ $http.profile | toJson }}
endpoint = {{ trim $http.endpoint | toJson }}
key_id = {{ trim $http.keyId | toJson }}
previous_key_ids = {{ $http.previousKeyIds | default (list) | toJson }}
{{- if eq $http.profile "transit" }}
mount = {{ trim (default "transit" $http.mount) | toJson }}
{{- end }}
{{- with trim (default "" $http.vaultNamespace) }}
vault_namespace = {{ . | toJson }}
{{- end }}
token_file = "/run/tirocrypt-kms-token/token"
{{- if trim (default "" $http.caCertSecret.name) }}
ca_cert_path = "/run/tirocrypt-kms-ca/ca.crt"
{{- end }}
{{- if trim (default "" $http.clientTlsSecret.name) }}
client_cert_path = "/run/tirocrypt-kms-client-tls/tls.crt"
client_key_path = "/run/tirocrypt-kms-client-tls/tls.key"
{{- end }}
timeout_secs = {{ int64 $http.timeoutSecs }}
{{- else if eq .Values.seal.type "pkcs11_uds" }}
{{- $p11 := .Values.seal.pkcs11 }}

[seal.pkcs11_uds]
socket_path = "/run/tirocrypt-pkcs11/sock/pkcs11.sock"
key_id = {{ trim $p11.keyLabel | toJson }}
previous_key_ids = {{ $p11.previousKeyIds | default (list) | toJson }}
timeout_secs = {{ int64 $p11.timeoutSecs }}
{{- end }}
{{- end -}}
