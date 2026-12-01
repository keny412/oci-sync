{{- define "oci-sync.name" -}}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{- end -}}

{{- define "oci-sync.labels" -}}
app.kubernetes.io/name: oci-sync
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ .root.Chart.Name }}-{{ .root.Chart.Version }}
{{- end -}}

{{- define "oci-sync.selector" -}}
app.kubernetes.io/name: oci-sync
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "oci-sync.image" -}}
{{- with .Values.image -}}
{{ .repository }}{{ if .digest }}@{{ .digest }}{{ else }}:{{ .tag | default $.Chart.AppVersion }}{{ end }}
{{- end -}}
{{- end -}}

{{- /* Least privilege, for the "restricted" Pod Security Standard. */ -}}
{{- define "oci-sync.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
fsGroupChangePolicy: OnRootMismatch
seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{- define "oci-sync.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end -}}

{{- define "oci-sync.probes" -}}
startupProbe: {httpGet: {path: /readyz, port: metrics}, periodSeconds: 2, failureThreshold: 60}
readinessProbe: {httpGet: {path: /readyz, port: metrics}, periodSeconds: 5, timeoutSeconds: 3}
livenessProbe: {httpGet: {path: /healthz, port: metrics}, periodSeconds: 10, timeoutSeconds: 3, failureThreshold: 6}
{{- end -}}

{{- define "oci-sync.env" -}}
{{- range $k, $v := . }}
{{- if not (kindIs "invalid" $v) }}
{{- if ne (toString $v) "" }}
- name: OCISYNC_{{ $k }}
  value: {{ toString $v | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "oci-sync.secretEnv" -}}
{{- range . }}
- name: OCISYNC_{{ . }}_FILE
  value: /etc/oci-sync/secret/{{ . }}
{{- end }}
{{- end -}}

{{- define "oci-sync.secretVolume" -}}
- name: secret
  secret:
    secretName: {{ required "existingSecret is required" .existingSecret }}
    defaultMode: 0440
    items:
      {{- range .secretKeys }}
      - {key: {{ . }}, path: {{ . }}}
      {{- end }}
{{- end -}}

{{- define "oci-sync.caPath" -}}
{{- if . }}/etc/oci-sync/ca/{{ . }}{{ end }}
{{- end -}}

{{- /* What both roles need to know. */ -}}
{{- define "oci-sync.common" -}}
REGISTRY_HOST: {{ .Values.registryHost | quote }}
SECRETS_PROVIDER: {{ .Values.secretsProvider | quote }}
{{- if eq .Values.secretsProvider "vault" }}
VAULT_ADDR: {{ required "vault.addr is required" .Values.vault.addr | quote }}
VAULT_MOUNT: {{ .Values.vault.mount | quote }}
VAULT_KEY: {{ .Values.vault.key | quote }}
VAULT_TOKEN_PATH: {{ required "vault.tokenPath is required" .Values.vault.tokenPath | quote }}
VAULT_CA_FILE: {{ include "oci-sync.caPath" .Values.ca.vault | quote }}
{{- else if eq .Values.secretsProvider "awskms" }}
KMS_KEY_ID: {{ required "kms.keyId is required" .Values.kms.keyId | quote }}
KMS_REGION: {{ required "kms.region is required" .Values.kms.region | quote }}
{{- end }}
{{- end -}}

{{- define "oci-sync.egress" -}}
{{- range . }}
{{- if .to }}
- to: {{- toYaml .to | nindent 4 }}
  ports:
    {{- range .ports }}
    - {protocol: TCP, port: {{ . }}}
    {{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "oci-sync.dns" -}}
{{- with .Values.networkPolicy.dns }}
- to: {{- toYaml . | nindent 4 }}
  ports:
    - {protocol: UDP, port: 53}
    - {protocol: TCP, port: 53}
{{- end }}
{{- end -}}
