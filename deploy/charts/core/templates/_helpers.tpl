{{/*
Expand the name of the chart. An empty nameOverride gives "ilm", not the chart name: releases with an empty override
have "ilm" in their selector, and a selector cannot change on an upgrade.
*/}}
{{- define "core.name" -}}
{{- default "ilm" .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "core.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default "ilm" .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The path of one of this chart's own keys as the user writes it, for error messages: "core.<key>" when Core is a
dependency of the ILM chart, "<key>" when this chart is rendered alone. Takes a list of the root context and the key.
*/}}
{{- define "core.valueKey" -}}
{{- $root := index . 0 -}}
{{- $key := index . 1 -}}
{{- if not $root.Chart.IsRoot -}}core.{{- end -}}
{{- $key -}}
{{- end -}}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "core.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "core.labels" -}}
helm.sh/chart: {{ include "core.chart" . }}
{{ include "core.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "core.selectorLabels" -}}
app.kubernetes.io/name: {{ include "core.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "core.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "core.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Resolve the effective Core workload type, applying the default once.
*/}}
{{- define "core.workloadType" -}}
{{- .Values.workloadType | default "Deployment" -}}
{{- end -}}

{{/*
Resolve the effective replica count (global overrides local). Single source of truth consumed
by core-deployment.yaml and core.multiReplica so the order lives in one place.
*/}}
{{- define "core.effectiveReplicaCount" -}}
{{- include "chart-lib.util.replicaCount" (dict "parts" (list .Values.global.replicaCount .Values.replicaCount)) -}}
{{- end -}}

{{/*
Whether Core is configured for multiple replicas (effective replicaCount > 1, or autoscaling
enabled with maxReplicas > 1). Returns "true" or "".
*/}}
{{- define "core.multiReplica" -}}
{{- $replicaCount := include "core.effectiveReplicaCount" . -}}
{{- $autoscalingEnabled := .Values.autoscaling.enabled -}}
{{- $maxReplicas := .Values.autoscaling.maxReplicas -}}
{{- if or (gt (int $replicaCount) 1) (and $autoscalingEnabled (gt (int $maxReplicas) 1)) -}}true{{- end -}}
{{- end -}}

{{/*
Validate autoscaling configuration. Call once from any template that processes autoscaling.
*/}}
{{- define "core.validateAutoscaling" -}}
{{- if and .Values.autoscaling.enabled (lt (int .Values.autoscaling.maxReplicas) 1) -}}
{{- fail (printf "%s must be a positive integer, got: %v" (include "core.valueKey" (list . "autoscaling.maxReplicas")) .Values.autoscaling.maxReplicas) -}}
{{- end -}}
{{- end -}}

{{/*
Return the image name
*/}}
{{- define "core.image" -}}
{{ include "chart-lib.images.image" (dict "image" .Values.image "global" .Values.global) }}
{{- end -}}

{{/*
Return the image name of the OPA
*/}}
{{- define "core.opa.image" -}}
{{ include "chart-lib.images.image" (dict "image" .Values.opa.image "global" .Values.global) }}
{{- end -}}

{{/*
Return the image name of the curl
*/}}
{{- define "core.curl.image" -}}
{{ include "chart-lib.images.image" (dict "image" .Values.curl.image "global" .Values.global) }}
{{- end -}}

{{/*
Return the image pull secret names
*/}}
{{- define "core.imagePullSecrets" -}}
{{- $images := list .Values.image .Values.opa.image .Values.curl.image }}
{{- if .Values.timeQualityMonitor }}
{{- $images = append $images .Values.timeQualityMonitor.image }}
{{- end }}
{{ include "chart-lib.images.pullSecrets" (dict "images" $images "global" .Values.global) }}
{{- end -}}

{{/*
Return the ephemeral volume configuration
*/}}
{{- define "core.ephemeralVolume" -}}
{{ include "chart-lib.volumes.ephemeral" (dict "volumes" .Values.volumes "global" .Values.global.volumes) }}
{{- end -}}

{{/*
Render init containers, if any
*/}}
{{- define "core.customization.initContainers" -}}
{{- include "chart-lib.customizations.render.yaml" ( dict "parts" (list .Values.global.initContainers .Values.initContainers) "context" $ ) }}
{{- end -}}

{{/*
Render sidecar containers, if any
*/}}
{{- define "core.customization.sidecarContainers" -}}
{{- include "chart-lib.customizations.render.yaml" ( dict "parts" (list .Values.global.sidecarContainers .Values.sidecarContainers) "context" $ ) }}
{{- end -}}

{{/*
Render additional volumes, if any
*/}}
{{- define "core.customization.volumes" -}}
{{- include "chart-lib.customizations.render.yaml" ( dict "parts" (list .Values.global.additionalVolumes .Values.additionalVolumes) "context" $ ) }}
{{- end -}}

{{/*
Render additional volume mounts, if any
*/}}
{{- define "core.customization.volumeMounts" -}}
{{- include "chart-lib.customizations.render.yaml" ( dict "parts" (list .Values.global.additionalVolumeMounts .Values.additionalVolumeMounts) "context" $ ) }}
{{- end -}}

{{/*
Render customized ports, if any
*/}}
{{- define "core.customization.ports" -}}
{{- include "chart-lib.customizations.render.yaml" ( dict "parts" (list .Values.global.additionalPorts .Values.additionalPorts) "context" $ ) }}
{{- end -}}

{{/*
Render customized environment variables, if any
*/}}
{{- define "core.customization.env" -}}
{{- include "chart-lib.customizations.render.yaml" ( dict "parts" (list .Values.global.additionalEnv.variables .Values.additionalEnv.variables) "context" $ ) }}
{{- end -}}

{{/*
Render customized environment variables from configmaps and secrets, if any
*/}}
{{- define "core.customization.envFrom" -}}
{{- include "chart-lib.customizations.render.configMapEnv" ( dict "parts" (list .Values.global.additionalEnv.configMaps .Values.additionalEnv.configMaps) "context" $ ) }}
{{- include "chart-lib.customizations.render.secretEnv" ( dict "parts" (list .Values.global.additionalEnv.secrets .Values.additionalEnv.secrets) "context" $ ) }}
{{- end -}}

{{/*
Render customized command and arguments, if any
*/}}
{{- define "core.image.command" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.image.command "context" $) }}
{{- end -}}

{{- define "core.image.args" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.image.args "context" $) }}
{{- end -}}

{{- define "core.opa.image.command" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.opa.image.command "context" $) }}
{{- end -}}

{{- define "core.opa.image.args" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.opa.image.args "context" $) }}
{{- end -}}

{{/*
Return the image name of the time-quality-monitor
*/}}
{{- define "core.timeQualityMonitor.image" -}}
{{ include "chart-lib.images.image" (dict "image" .Values.timeQualityMonitor.image "global" .Values.global) }}
{{- end -}}

{{- define "core.timeQualityMonitor.image.command" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.timeQualityMonitor.image.command "context" $) }}
{{- end -}}

{{- define "core.timeQualityMonitor.image.args" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.timeQualityMonitor.image.args "context" $) }}
{{- end -}}

{{/*
Return true when Core uses the provisioning service that the ILM chart installs
instead of an externally configured provisioning API.
*/}}
{{- define "core.provisioning.useLocalSubchart" -}}
{{- if and (not .Values.global.provisioning.apiUrl) (((.Values.global.provisioning).rabbitMq).enabled) -}}true{{- end -}}
{{- end -}}

{{/*
Init container for provisioning the per-instance queue.
Rendered when proxy support is enabled and either the in-cluster bootstrap
service or an external provisioning API is configured.
Calls POST /api/v1/queues on the provisioning API. The JSON body is built
from global.provisioning.queue.* values inside a quoted heredoc, so the
shell never expands characters coming from values; only the literal
${HOSTNAME} token is substituted with the pod name. Transient transport
failures and transient statuses (408, 429, 5xx) are retried; permanent
transport failures (curl exit 1 unsupported protocol, 3 malformed URL, 60
TLS verification failure) and other 4xx responses print a diagnostic and
fail the init container immediately.
*/}}
{{- define "core.initContainer.provisionQueue" -}}
{{- $localProvisioningApi := eq (include "core.provisioning.useLocalSubchart" .) "true" }}
{{- if and .Values.global.proxy.enabled (or (((.Values.global.provisioning).rabbitMq).enabled) .Values.global.provisioning.apiUrl) }}
{{- $q := .Values.global.provisioning.queue | default dict }}
{{- if not (kindIs "map" $q) }}
{{- fail "global.provisioning.queue must be a map" }}
{{- end }}
{{- if not (and (kindIs "string" $q.exchange) $q.exchange) }}
{{- fail "global.provisioning.queue.exchange must be a non-empty string" }}
{{- end }}
{{- if not (and (kindIs "string" $q.routingKey) $q.routingKey) }}
{{- fail "global.provisioning.queue.routingKey must be a non-empty string" }}
{{- end }}
{{- if and (hasKey $q "properties") (not (kindIs "slice" $q.properties)) (not (kindIs "invalid" $q.properties)) }}
{{- fail "global.provisioning.queue.properties must be a list of name/value entries" }}
{{- end }}
{{- $props := dict }}
{{- range $i, $p := $q.properties }}
{{- if not (kindIs "map" $p) }}
{{- fail (printf "global.provisioning.queue.properties[%d] must be a map with name and value keys" $i) }}
{{- end }}
{{- if not (and (kindIs "string" $p.name) $p.name) }}
{{- fail (printf "global.provisioning.queue.properties[%d].name must be a non-empty string" $i) }}
{{- end }}
{{- if not (hasKey $p "value") }}
{{- fail (printf "global.provisioning.queue.properties[%d] (%s) must have a value key" $i $p.name) }}
{{- end }}
{{- if hasKey $props $p.name }}
{{- fail (printf "global.provisioning.queue.properties[%d] repeats name %q; each argument may be given once" $i $p.name) }}
{{- end }}
{{- $_ := set $props $p.name $p.value }}
{{- end }}
- name: provision-instance-queue
  image: {{ include "core.curl.image" . }}
  imagePullPolicy: {{ .Values.curl.image.pullPolicy }}
  {{- if .Values.curl.image.securityContext }}
  securityContext: {{- .Values.curl.image.securityContext | toYaml | nindent 4 }}
  {{- end }}
  {{- if .Values.curl.image.resources }}
  resources: {{- toYaml .Values.curl.image.resources | nindent 4 }}
  {{- end }}
  env:
    - name: PROVISIONING_API_URL
      {{- if .Values.global.provisioning.apiUrl }}
      value: {{ .Values.global.provisioning.apiUrl | quote }}
      {{- else }}
      value: {{ printf "http://provisioning-rabbitmq-service:%s" (toString .Values.platform.provisioningRabbitMq.port) | quote }}
      {{- end }}
    {{- if and $localProvisioningApi .Values.platform.provisioningRabbitMq.securityEnabled }}
    - name: PROVISIONING_API_KEY
      valueFrom:
        secretKeyRef:
          name: provisioning-rabbitmq-secret
          key: securityApiKey
    {{- else if and (not $localProvisioningApi) .Values.global.provisioning.apiKey }}
    - name: PROVISIONING_API_KEY
      valueFrom:
        secretKeyRef:
          name: provisioning-secret
          key: provisioningApiKey
    {{- end }}
  command:
    - /bin/sh
    - -c
    - |
      HOSTNAME=$(hostname)
      BODY=$(cat <<'EOF'
      {
        "name": "${HOSTNAME}",
        "exchange": {{ $q.exchange | toJson }},
        "routingKey": {{ $q.routingKey | toJson }},
        "properties": {{ $props | toJson }}
      }
      EOF
      )
      BODY=$(printf '%s' "$BODY" | sed "s/\${HOSTNAME}/${HOSTNAME}/g")
      while true; do
        if [ -n "${PROVISIONING_API_KEY:-}" ]; then
          OUT=$(curl -sS --connect-timeout 5 --max-time 30 -w '\n%{http_code}' -X POST "${PROVISIONING_API_URL}/api/v1/queues" \
            -H "Content-Type: application/json" \
            -H "X-API-Key: ${PROVISIONING_API_KEY}" \
            -d "${BODY}")
          RC=$?
        else
          OUT=$(curl -sS --connect-timeout 5 --max-time 30 -w '\n%{http_code}' -X POST "${PROVISIONING_API_URL}/api/v1/queues" \
            -H "Content-Type: application/json" \
            -d "${BODY}")
          RC=$?
        fi
        if [ "$RC" -ne 0 ]; then
          case "$RC" in
            1|3|60)
              echo "Provisioning request to ${PROVISIONING_API_URL} failed permanently (curl exit ${RC}), not retrying"
              exit 1
              ;;
            *)
              echo "Provisioning request to ${PROVISIONING_API_URL} failed (curl exit ${RC}), retrying in 5s..."
              sleep 5
              continue
              ;;
          esac
        fi
        CODE=$(printf '%s' "$OUT" | tail -n 1)
        RESPONSE=$(printf '%s' "$OUT" | sed '$d')
        case "$CODE" in
          2??)
            echo "Instance queue provisioned for ${HOSTNAME}"
            exit 0
            ;;
          408|429|5??)
            echo "Provisioning API at ${PROVISIONING_API_URL} not ready (HTTP ${CODE}), retrying in 5s..."
            sleep 5
            ;;
          *)
            echo "Queue provisioning failed (HTTP ${CODE}): ${RESPONSE}"
            exit 1
            ;;
        esac
      done
{{- end }}
{{- end -}}

{{/* Keep provider registration independent from enabled OAuth and admin registration. */}}
{{- define "core.registerInternalKeycloak" -}}
{{- $enabled := true -}}
{{- if hasKey .Values "registerInternalKeycloak" -}}
{{- if not (kindIs "bool" .Values.registerInternalKeycloak) -}}
{{- fail (printf "%s must be a boolean" (include "core.valueKey" (list . "registerInternalKeycloak"))) -}}
{{- end -}}
{{- $enabled = .Values.registerInternalKeycloak -}}
{{- end -}}
{{- if and .Values.global.keycloak.enabled $enabled -}}true{{- end -}}
{{- end -}}

{{/* Preserve generated-name rules unless a global or local existing bundle is selected. */}}
{{- define "core.messagingSecretName" -}}
{{- if and .Values.messaging.existingSecret (not .Values.global.messaging.existingSecret) .Values.global.config.enabled -}}
{{- fail "Use global.messaging.existingSecret for the ILM shared messaging bundle" -}}
{{- end -}}
{{- $existing := pluck "existingSecret" .Values.global.messaging .Values.messaging | compact | first -}}
{{- if $existing -}}
{{- $existing -}}
{{- else -}}
messaging-secret
{{- end -}}
{{- end -}}

{{/*
The dialect of an external broker: "rabbitmq" (the default) or "servicebus". The bundled broker is RabbitMQ. The broker
type and the authentication are read from global values only, as the scheduler subchart sees only those, and for the
same reason Service Bus needs the global external switch rather than Core's own.
*/}}
{{- define "core.messaging.brokerType" -}}
{{- range $key := list "brokerType" "authentication" -}}
{{- if dig "external" $key "" $.Values.messaging -}}
{{- $localKey := include "core.valueKey" (list $ (printf "messaging.external.%s" $key)) -}}
{{- fail (printf "Set global.messaging.external.%s instead of %s, so that Core and the scheduler agree" $key $localKey) -}}
{{- end -}}
{{- end -}}
{{- $type := .Values.global.messaging.external.brokerType | default "" -}}
{{- $authentication := .Values.global.messaging.external.authentication | default "" -}}
{{- if not (has $type (list "" "rabbitmq" "servicebus")) -}}
{{- fail (printf "global.messaging.external.brokerType must be rabbitmq or servicebus, got: %s" $type) -}}
{{- end -}}
{{- if not (has $authentication (list "" "credentials" "entraId")) -}}
{{- fail (printf "global.messaging.external.authentication must be credentials or entraId, got: %s" $authentication) -}}
{{- end -}}
{{- if and (or (eq $type "servicebus") (eq $authentication "entraId")) (not .Values.global.messaging.external.enabled) -}}
{{- fail "global.messaging.external.brokerType: servicebus or authentication: entraId requires global.messaging.external.enabled: true, which reaches both Core and the scheduler" -}}
{{- end -}}
{{- $type | default "rabbitmq" -}}
{{- end -}}

{{/*
Whether Core, the scheduler and the time-quality monitor authenticate to an external Service Bus with Entra ID rather
than with the broker credentials. Returns "true" or "".
*/}}
{{- define "core.messaging.entraId" -}}
{{- $type := include "core.messaging.brokerType" . -}}
{{- if eq (.Values.global.messaging.external.authentication | default "") "entraId" -}}
{{- if ne $type "servicebus" -}}
{{- fail "global.messaging.external.authentication: entraId requires global.messaging.external.brokerType: servicebus" -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{/*
BROKER_TYPE and BROKER_URL for an external Service Bus. A variable that additionalEnv.variables already sets is left to
it, so a custom broker URL keeps working and no variable is rendered twice.
*/}}
{{- define "core.messaging.serviceBusEnv" -}}
{{- if eq (include "core.messaging.brokerType" .) "servicebus" -}}
{{- $url := include "core.messaging.serviceBusUrl" . -}}
{{- $names := list -}}
{{- range concat (.Values.global.additionalEnv.variables | default list) (.Values.additionalEnv.variables | default list) -}}
{{- $names = append $names (tpl (toString (.name | default "")) $) -}}
{{- end -}}
{{- if not (has "BROKER_TYPE" $names) }}
- name: BROKER_TYPE
  value: "SERVICEBUS"
{{- end }}
{{- if not (has "BROKER_URL" $names) }}
- name: BROKER_URL
  value: {{ $url | quote }}
{{- end }}
{{- end -}}
{{- end -}}

{{/* The plain AMQPS URL of an external Service Bus namespace, from global values only like the scheduler's. */}}
{{- define "core.messaging.serviceBusUrl" -}}
{{- $host := .Values.global.messaging.external.host -}}
{{- $port := .Values.global.messaging.external.amqp.port -}}
{{- if not (and $host $port) -}}
{{- fail "global.messaging.external.host and global.messaging.external.amqp.port are required when the broker type is servicebus" -}}
{{- end -}}
{{- printf "amqps://%s:%v" $host $port -}}
{{- end -}}

{{/*
The time-quality monitor sidecar's env: the chart's variables, then its own additionalEnv.variables, which replace a chart
variable of the same name so that none renders twice. Under Entra ID the sidecar gets no broker username or password, so it can
start only with Entra ID settings of its own.
*/}}
{{- define "core.timeQualityMonitor.env" -}}
{{- $ctx := .context -}}
{{- $own := $ctx.Values.timeQualityMonitor.additionalEnv | default dict -}}
{{- $variables := $own.variables | default list -}}
{{- $entraId := include "core.messaging.entraId" $ctx -}}
{{- if and $entraId (not (or $variables $own.configMaps $own.secrets)) -}}
{{- fail (printf "%s must give the time-quality monitor its Entra ID settings when global.messaging.external.authentication is entraId, as it then gets no broker username or password" (include "core.valueKey" (list $ctx "timeQualityMonitor.additionalEnv"))) -}}
{{- end -}}
{{- $secretName := include "core.messagingSecretName" $ctx -}}
{{- $env := list (dict "name" "LISTEN_PORT" "value" (toString .port)) -}}
{{- $env = append $env (dict "name" "LOG_LEVEL" "value" (toString $ctx.Values.timeQualityMonitor.logging.level)) -}}
{{- $env = append $env (dict "name" "BROKER_HOST" "valueFrom" (dict "configMapKeyRef" (dict "name" "messaging-configmap" "key" "messaging.host"))) -}}
{{- $env = append $env (dict "name" "BROKER_PORT" "valueFrom" (dict "configMapKeyRef" (dict "name" "messaging-configmap" "key" "messaging.amqp.port"))) -}}
{{- if not $entraId -}}
{{- $env = append $env (dict "name" "BROKER_USERNAME" "valueFrom" (dict "secretKeyRef" (dict "name" $secretName "key" "messaging.time-quality-monitor.username"))) -}}
{{- $env = append $env (dict "name" "BROKER_PASSWORD" "valueFrom" (dict "secretKeyRef" (dict "name" $secretName "key" "messaging.time-quality-monitor.password"))) -}}
{{- end -}}
{{- $env = append $env (dict "name" "BROKER_VIRTUAL_HOST" "value" (pluck "virtualHost" $ctx.Values.global.messaging $ctx.Values.messaging | compact | first | default "/" | toString)) -}}
{{- /* The plain URL, never Core's additionalEnv override: a failover:(...) form is for Core's Java client. */ -}}
{{- if eq (include "core.messaging.brokerType" $ctx) "servicebus" -}}
{{- $env = append $env (dict "name" "BROKER_TYPE" "value" "SERVICEBUS") -}}
{{- $env = append $env (dict "name" "BROKER_URL" "value" (include "core.messaging.serviceBusUrl" $ctx)) -}}
{{- end -}}
{{- $names := list -}}
{{- range $variables -}}
{{- $names = append $names (tpl (toString (.name | default "")) $ctx) -}}
{{- end -}}
{{- $kept := list -}}
{{- range $env -}}
{{- if not (has .name $names) -}}
{{- $kept = append $kept . -}}
{{- end -}}
{{- end -}}
{{- if $kept -}}
{{- toYaml $kept -}}
{{- end -}}
{{- if $variables }}
{{ include "chart-lib.customizations.render.yaml" (dict "parts" (list $variables) "context" $ctx) }}
{{- end -}}
{{- end -}}

{{/* The time-quality monitor sidecar's envFrom, from its own additionalEnv only. */}}
{{- define "core.timeQualityMonitor.envFrom" -}}
{{- $own := .Values.timeQualityMonitor.additionalEnv | default dict -}}
{{- include "chart-lib.customizations.render.configMapEnv" (dict "parts" (list $own.configMaps) "context" $) }}
{{- include "chart-lib.customizations.render.secretEnv" (dict "parts" (list $own.secrets) "context" $) }}
{{- end -}}

{{/* Whether the MCP server is installed (global.mcp.enabled). Returns "true" or "". */}}
{{- define "core.mcp.enabled" -}}
{{- if .Values.global.mcp.enabled -}}true{{- end -}}
{{- end -}}

{{/*
Whether MCP's users sign in through the bundled Keycloak (global.mcp.identity.mode managed), which the realm import and
the provider registration then prepare for MCP. Returns "true" or "".
*/}}
{{- define "core.mcp.managed" -}}
{{- if and (include "core.mcp.enabled" .) (eq .Values.global.mcp.identity.mode "managed") -}}true{{- end -}}
{{- end -}}

{{/*
The members of the bundled provider's registration that make ilm-mcp its allowed delegate, while MCP is managed; empty
otherwise. Core registers the provider only when it starts, so its pod carries their hash and restarts when they change.
*/}}
{{- define "core.mcp.delegateFields" -}}
{{- if eq (include "core.mcp.managed" .) "true" -}}
"allowedDelegates": ["ilm-mcp"],
"delegateClaim": "client_id",
{{- end -}}
{{- end -}}

{{/*
The client certificate header. It is a global value because the gateway that sets the header reads the same key.
*/}}
{{- define "core.clientCertHeader" -}}
{{- dig "auth" "header" "certificate" "" .Values.global | default "ssl-client-cert" -}}
{{- end -}}

{{/*
What the trusted certificates of the pod depend on, as the ILM chart puts them into the trusted-certificates Secret: the
global value or else the local one and, on an upgrade with a generated administrator, the administrator CA. Core reads
the certificates into an environment variable, so only a restart picks up a change.
*/}}
{{- define "core.trustedCertificates.inputs" -}}
{{- $trusted := pluck "certificates" .Values.global.trusted .Values.trusted | compact | first -}}
{{- $inputs := dict "certificates" $trusted -}}
{{- if and $trusted .Release.IsUpgrade (eq .Values.registerAdmin.source "generated") -}}
{{- with (lookup "v1" "Secret" .Release.Namespace "admin-ca-keypair").data -}}
{{- $_ := set $inputs "administratorCa" (index . "tls.crt") -}}
{{- end -}}
{{- end -}}
{{- $inputs | toJson -}}
{{- end -}}
