{{- define "fileport.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "fileport.fullname" -}}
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

{{- define "fileport.selectorLabels" -}}
app.kubernetes.io/name: {{ include "fileport.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "fileport.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "fileport.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "fileport.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "fileport.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "fileport.secretName" -}}
{{- default (include "fileport.fullname" .) .Values.secrets.existingSecret }}
{{- end }}

{{- define "fileport.publicUrl" -}}
{{- default (printf "https://%s" .Values.public.host) .Values.config.publicUrl }}
{{- end }}

{{- define "fileport.adminUrl" -}}
{{- default (printf "https://%s" .Values.admin.host) .Values.config.adminUrl }}
{{- end }}

{{- define "fileport.dataClaim" -}}
{{- default (printf "%s-data" (include "fileport.fullname" .)) .Values.database.sqlite.persistence.existingClaim }}
{{- end }}

{{/* What FILEPORT_LOCAL_USERS is set to: one `username:hash` per line. */}}
{{- define "fileport.localUsers" -}}
{{- range $i, $user := .Values.auth.local.users }}
{{- if $i }}{{ "\n" }}{{ end }}
{{- $user.username }}:{{ $user.passwordHash }}
{{- end }}
{{- end }}

{{/* Fails the rendering on configurations that cannot work. */}}
{{- define "fileport.validate" -}}
{{- if not .Values.public.host }}{{ fail "public.host is required (hostname of the share links)" }}{{ end }}
{{- if not .Values.admin.host }}{{ fail "admin.host is required (hostname of the admin UI)" }}{{ end }}
{{- if eq .Values.public.host .Values.admin.host }}{{ fail "public.host and admin.host must be different hostnames" }}{{ end }}
{{- if not (or .Values.oidc.issuer .Values.auth.local.users) }}
{{- fail "no way to log in: set oidc.issuer or add users under auth.local.users" }}
{{- end }}
{{- if and .Values.oidc.issuer (not .Values.oidc.clientId) }}{{ fail "oidc.clientId is required" }}{{ end }}
{{- $users := dict }}
{{- range .Values.auth.local.users }}
{{- $username := toString .username | lower }}
{{- if not (regexMatch "^[a-z0-9._@-]{1,64}$" $username) }}
{{- fail (printf "auth.local.users: invalid username %q (letters, digits and . _ - @, at most 64 characters)" (toString .username)) }}
{{- end }}
{{- if hasKey $users $username }}{{ fail (printf "auth.local.users: duplicate username %q" $username) }}{{ end }}
{{- $_ := set $users $username true }}
{{- if $.Values.secrets.existingSecret }}
{{- if .passwordHash }}
{{- fail (printf "auth.local.users: with secrets.existingSecret the hash of %q belongs into that Secret, not into the values" $username) }}
{{- end }}
{{- else if not (hasPrefix "$argon2id$" (toString .passwordHash)) }}
{{- fail (printf "auth.local.users: %q needs a passwordHash created with `fileport hash-password`" $username) }}
{{- end }}
{{- end }}
{{- if and (eq .Values.database.type "sqlite") (gt (int .Values.replicaCount) 1) }}
{{- fail "replicaCount > 1 requires database.type=postgres (SQLite supports a single replica)" }}
{{- end }}
{{- if not .Values.secrets.existingSecret }}
{{- if and .Values.oidc.issuer (not .Values.secrets.oidcClientSecret) }}
{{- fail "set secrets.existingSecret or secrets.oidcClientSecret" }}
{{- end }}
{{- if and (eq .Values.database.type "postgres") (not .Values.secrets.databaseUrl) }}
{{- fail "database.type=postgres needs secrets.existingSecret or secrets.databaseUrl" }}
{{- end }}
{{- if and .Values.secrets.secretKey (lt (len .Values.secrets.secretKey) 32) }}
{{- fail "secrets.secretKey must have at least 32 characters" }}
{{- end }}
{{- end }}
{{- $seen := dict }}
{{- range .Values.mounts }}
{{- if not (regexMatch "^[a-z0-9][a-z0-9_-]{0,31}$" (toString .name)) }}
{{- fail (printf "mounts: invalid name %q (lowercase letters, digits, '-' and '_', at most 32 characters)" (toString .name)) }}
{{- end }}
{{- if hasKey $seen .name }}{{ fail (printf "mounts: duplicate name %q" .name) }}{{ end }}
{{- $_ := set $seen .name true }}
{{- if not .volume }}{{ fail (printf "mounts: %q needs a volume" .name) }}{{ end }}
{{- end }}
{{- end }}
