# Core - ILM

This is the Helm chart of Core, the backend component of the ILM platform. It is a component of the umbrella chart
`ilm` (repository [helm-charts](https://github.com/OmniTrustILM/helm-charts), directory `charts/ilm`) and is not
installed alone: it needs objects and services that the `ilm` chart provides. The chart is published to
`oci://hub.omnitrustregistry.com/ilm-helm/core`. The `ilm` chart takes it as a dependency from version 2.22.0, so set
its values under the key `core` in the values of the `ilm` chart, as `core.<key>`. Earlier versions of the `ilm` chart
render Core from their own templates and read these keys at their top level. The `global` values stay at the top level:

```yaml
global:
  hostName: ilm.example.com
core:
  logging:
    level: DEBUG
```

## Upgrading

Upgrade Core with the `ilm` chart. Before the upgrade to 2.22.0, read
[To 2.22.0](https://github.com/OmniTrustILM/helm-charts/blob/main/charts/ilm/docs/upgrading.md#to-2220): the values of
Core move under `core`, and some of them change or are removed.

## What the chart renders

| Object | Name | Rendered |
|--------|------|----------|
| Deployment | `core-deployment` | With `workloadType: Deployment` (default) |
| StatefulSet | `core` | With `workloadType: StatefulSet`, instead of the Deployment |
| Service | `core-service` | Always |
| Service (headless) | `core-service-headless` | With `workloadType: StatefulSet` |
| Secret | `core-secret` | Without `database.existingSecret`. Holds the database username and password |
| ConfigMap | `core-scripts-configmap` | When at least one [post-start script](#post-start-scripts) is on |
| ServiceAccount | `ilm-sa` | Always. The name comes from `serviceAccount.name` |
| Pod | `<release>-platform-core-test-connection` | Only by `helm test` |

The pod runs the containers `core` and `auth-opa`, and `time-quality-monitor` when `timeQualityMonitor.enabled` is
`true`.

Do not change these names, the labels or the selector. The selector is `app.kubernetes.io/name: platform-core` (from the
default `nameOverride`) and `app.kubernetes.io/instance` with the release name. Kubernetes does not allow a change of the
selector of an existing Deployment or StatefulSet, so an upgrade with another selector fails.

## What the chart expects from the platform

### Objects

The chart reads these objects by fixed name and does not render them. They must exist in the release namespace.

| Object | Name | What Core takes from it | Used when |
|--------|------|-------------------------|-----------|
| ConfigMap | `messaging-configmap` | Broker host and port: `messaging.host`, `messaging.amqp.port` | Always |
| Secret | `messaging-secret` | Broker credentials: `messaging.core.username`, `messaging.core.password`. The time-quality monitor takes `messaging.time-quality-monitor.username` and `messaging.time-quality-monitor.password` | Always, except with `global.messaging.external.authentication: entraId` |
| Secret | `trusted-certificates` | Trusted CA certificates: `ca.crt` | Always |
| Secret | `admin-certificate-secret` | Certificate of the first administrator: `tls.crt` | `registerAdmin.enabled` is `true` |
| Secret | `provisioning-secret` | API key of an external provisioning service: `provisioningApiKey` | `global.provisioning.apiKey` is set and the bundled provisioning service is not used |
| Secret | `provisioning-rabbitmq-secret` | API key of the bundled provisioning service: `securityApiKey` | The bundled provisioning service is used and `platform.provisioningRabbitMq.securityEnabled` is `true` |

The bundled provisioning service is used when `global.provisioning.rabbitMq.enabled` is `true` and
`global.provisioning.apiUrl` is empty.

`global.messaging.existingSecret` replaces `messaging-secret` with another Secret that has the same keys. The local
`messaging.existingSecret` works only with `global.config.enabled: false`; otherwise rendering fails, unless the global
key is also set.

### Services

| Service | Used for | Port value | Default |
|---------|----------|------------|---------|
| `auth-service` | Authentication service | `platform.authService.port` | `8080` |
| `auth-opa-policies-service` | Policy bundle for the `auth-opa` container | `platform.authOpaPolicies.port` | `8080` |
| `scheduler-service-service` | Scheduler | `platform.schedulerService.port` | `8080` |
| `provisioning-rabbitmq-service` | Bundled provisioning service, when `global.provisioning.rabbitMq.enabled` is `true` | `platform.provisioningRabbitMq.port` | `8077` |
| `keycloak-internal-service` | Token and key set endpoints of the bundled Keycloak, when its registration is on | `platform.keycloakInternal.port` | `8080` |

`platform.provisioningRabbitMq.securityEnabled` (default `false`) says whether the bundled provisioning service asks for
an API key.

Core cannot read the values of sibling charts. This chart therefore holds copies of them under `platform`, and the `ilm`
chart checks that the copies equal the values of the other charts. When you change such a port, change both values.

An init container waits for the authentication service, the policies, the message broker and the scheduler, and for the
bundled provisioning service when it is enabled.

### Global values

A non-empty `global` value takes precedence over the local value of the same meaning. An empty or `false` one does
not: the local value then counts. The templates read these keys:

| Key | Used for |
|-----|----------|
| `global.replicaCount` | Number of replicas. The default `1` takes precedence over `replicaCount` |
| `global.config.enabled` | Refuses a local `messaging.existingSecret` when `true` |
| `global.image.registry`, `global.image.repository` | Registry and repository of all images |
| `global.image.pullSecrets` | Pull secrets, added to those of the images |
| `global.volumes.ephemeral.*` | Volume for `/tmp` |
| `global.database.type`, `.host`, `.port`, `.name` | Database URL |
| `global.database.username`, `.password` | Content of `core-secret` |
| `global.database.pgBouncer.enabled`, `.host`, `.port` | When enabled (default), Core connects to this host and port instead of the database host and port |
| `global.database.socketTimeoutSeconds` | Database socket timeout |
| `global.trusted.certificates` | Trusted CA certificates in PEM for the whole platform; restarts Core on a change |
| `global.httpProxy`, `global.httpsProxy`, `global.noProxy` | Proxy environment variables of Core |
| `global.hostName` | Public host name in the Keycloak registration |
| `global.auth.header.certificate` | Name of the header with the client certificate. No default in the values; the template falls back to `ssl-client-cert` |
| `global.feAdministrator.postLogoutUrl` | Address after sign-out in the Keycloak registration, for a UI that is served from another address. Empty: `https://<global.hostName>/administrator/`. Keycloak must allow the same address. Restarts Core on a change |
| `global.keycloak.enabled` | Turns on the registration of the bundled Keycloak, together with `registerInternalKeycloak` |
| `global.keycloak.clientSecret`, `global.keycloak.clientSecretRef` | Client secret for that registration. The reference (`name`, `key`) takes precedence |
| `global.mcp.enabled`, `global.mcp.identity.mode` | With `true` and `managed`, the registration names `ilm-mcp` as an allowed delegate |
| `global.admin.username`, `.name`, `.surname`, `.email` | Data of the first administrator |
| `global.messaging.existingSecret` | Secret to use instead of `messaging-secret` |
| `global.messaging.virtualHost` | Virtual host of the broker |
| `global.messaging.timeQuality.enabled` | Time-quality messaging of Core |
| `global.messaging.external.enabled`, `.host`, `.amqp.port` | External broker: the address the init container waits for, and the Service Bus URL |
| `global.messaging.external.brokerType`, `.authentication` | `rabbitmq` or `servicebus`; `credentials` or `entraId`. Can be set only here, not under `messaging`. `servicebus` needs `global.messaging.external.enabled`, a host and a port; `entraId` needs `servicebus` |
| `global.messaging` (whole map) | Hash that restarts Core, see [Restarts](#restarts) |
| `global.provisioning.apiUrl`, `global.provisioning.apiKey` | External provisioning service |
| `global.provisioning.rabbitMq.enabled` | Bundled provisioning service. No default in this chart; read as `false` when missing |
| `global.provisioning.trustedCertificates.enabled` | Core manages platform trust through the provisioning service |
| `global.provisioning.queue.exchange`, `.routingKey`, `.properties` | Queue that an init container creates for each pod, when `global.proxy.enabled` is `true` and a provisioning service is configured |
| `global.proxy.enabled` | Proxy support of Core |
| `global.initContainers`, `global.sidecarContainers` | Containers added to the pod |
| `global.additionalVolumes`, `global.additionalVolumeMounts` | Volumes added to the pod, mounts added to the `core` container |
| `global.additionalPorts` | Ports added to `core-service` |
| `global.additionalEnv.variables`, `.configMaps`, `.secrets` | Environment added to the `core` container |

This chart defines a default for a `global` key only with the same value as the `ilm` chart. A `global` default of a
subchart can reach the other charts, so a different value here could change them.

### Certificates

The chart has no default certificates. It refuses values without

- a trusted CA certificate in `global.trusted.certificates` or `trusted.certificates`,
- a certificate in `registerAdmin.admin.certificate`, when `registerAdmin.enabled` is `true` and `registerAdmin.source`
  is `external`.

For a demo or for development, `demo.enabled: true` uses a test CA and a test administrator where these values are
empty. Their private keys are public, so anyone can sign in as the administrator of such an installation. The switch adds
nothing to certificates that you set. Without the switch, the chart also refuses values that contain one of the two test
certificates.

### Post-start scripts

The `core` container runs up to two scripts after it starts. Both wait until Core and the `auth-opa` container accept
connections, and then call the API of Core on `localhost`.

`register-admin.sh` registers the first administrator. It runs when `registerAdmin.enabled` is `true`. Its inputs are:

- Username, name, surname and email: `global.admin.*` first, then `registerAdmin.admin.*`.
- Description: `registerAdmin.admin.description`.
- Certificate: `tls.crt` from the Secret `admin-certificate-secret`.

`register-internal-keycloak.sh` registers the bundled Keycloak as the OAuth2 provider `internal`. It runs when both
`global.keycloak.enabled` and `registerInternalKeycloak` are `true`. Its inputs are:

- Public host name: `global.hostName`.
- Address after sign-out: `global.feAdministrator.postLogoutUrl`, otherwise `/administrator/` on the public host name.
- Port of `keycloak-internal-service`: `platform.keycloakInternal.port`.
- Cluster domain: `clustering.domain`.
- Client secret: `global.keycloak.clientSecretRef` when set, otherwise `global.keycloak.clientSecret`.
- MCP delegate: `global.mcp.enabled` and `global.mcp.identity.mode`.

## Restarts

The pod template carries hashes of some values. A change of a hash restarts Core.

| Annotation | Hash of | Rendered |
|------------|---------|----------|
| `checksum/trusted-certificates-local` | The certificates in use, `global.trusted.certificates` or else `trusted.certificates`, and, on an upgrade with `registerAdmin.source: generated`, the administrator CA (`tls.crt`) found in the Secret `admin-ca-keypair` | Always |
| `checksum/trusted-certificates-global` | The Secret made from `global.trusted.certificates` | `global.trusted.certificates` is set |
| `checksum/mq-secret` | `global.messaging` and `messaging` | Neither `global.messaging.existingSecret` nor `messaging.existingSecret` is set |
| `checksum/mcp-delegate` | The MCP delegate in the Keycloak registration | The Keycloak registration is on, `global.mcp.enabled` is `true` and `global.mcp.identity.mode` is `managed` |
| `checksum/post-logout-url` | `global.feAdministrator.postLogoutUrl` | The Keycloak registration is on and the value is set |

A change of the bundled broker's own credentials in the `ilm` chart (`messagingService.messaging.*`) does not restart
Core. Set the credentials under `global.messaging.*` to restart Core when they change. The chart does not see a change
inside an existing Secret either; restart Core yourself after it.

## Parameters

[values.yaml](values.yaml) holds all values with comments. The top level is closed by
[values.schema.json](values.schema.json): an unknown top-level key fails `helm lint` and the installation. Nested keys
are not checked, so a misspelled nested key is ignored without an error.

### Workload

| Parameter | Description | Default |
|-----------|-------------|---------|
| `nameOverride` | Value of the selector label `app.kubernetes.io/name`. Do not change it | `platform-core` |
| `fullnameOverride` | Full name, used for the test Pod and for the ServiceAccount without a name | `""` |
| `workloadType` | `Deployment` or `StatefulSet`. A StatefulSet needs Kubernetes 1.28 or later, unless `platformInstanceId` is set | `Deployment` |
| `replicaCount` | Number of replicas, used when `global.replicaCount` is not set | `1` |
| `autoscaling.enabled` | Leaves `replicas` out of the workload, so that an autoscaler of your own can control it. This chart does not render an autoscaler | `false` |
| `autoscaling.maxReplicas` | Must be at least `1`. With autoscaling, a value above `1` counts as multiple replicas | `100` |
| `platformInstanceId` | Instance ID (0-65535) for the serial number generator, for a single replica only. Empty: from the pod ordinal in a StatefulSet, from the pod IP address in a Deployment | `""` |
| `service.type` | Type of `core-service` | `ClusterIP` |
| `service.port` | Port of the Services and of the `core` container | `8080` |
| `serviceAccount.name` | Name of the ServiceAccount | `ilm-sa` |
| `serviceAccount.create` | Selects the name when `serviceAccount.name` is empty: the full name with `true`, `default` with `false` | `true` |
| `serviceAccount.annotations` | Annotations of the ServiceAccount | `{}` |
| `podLabels`, `podAnnotations` | Labels and annotations added to the pod | `{}` |
| `podSecurityContext` | Security context of the pod | `{}` |
| `nodeSelector` | Labels that a node must have to run the pod | `{}` |
| `tolerations` | Taints of nodes that the pod tolerates | `[]` |
| `affinity` | Affinity rules of the pod | `{}` |
| `volumes.ephemeral.type` | Volume for `/tmp`: `memory`, `storage` or `custom` | `memory` |
| `volumes.ephemeral.sizeLimit` | Size of the volume | `1Mi` |
| `volumes.ephemeral.storageClassName` | Storage class for the type `storage` | `""` |
| `volumes.ephemeral.custom` | Volume definition for the type `custom` | `{}` |

### Core

| Parameter | Description | Default |
|-----------|-------------|---------|
| `logging.level` | Log level of Core | `INFO` |
| `logging.format` | Console log format: `text`, `ecs` or `logstash`. Empty: the default of Core | `""` |
| `javaOpts` | Value of `JAVA_OPTS` | `""` |
| `database.existingSecret` | Secret with the keys `jdbcUsername` and `jdbcPassword`, used instead of `core-secret`. Must have another name | `""` |
| `database.type` | Only `postgresql` is supported | `postgresql` |
| `database.host`, `database.port` | Database address, used when `global.database.pgBouncer.enabled` is `false` | `host.docker.internal`, `5432` |
| `database.name` | Database name | `ilmdb` |
| `database.username`, `database.password` | Database credentials | `ilmuser`, `your-strong-password` |
| `database.socketTimeoutSeconds` | Database socket timeout, 1 to 86400 seconds. Empty: no timeout | `""` |
| `demo.enabled` | Uses the test CA and the test administrator where no certificate is set, see [Certificates](#certificates) | `false` |
| `trusted.certificates` | Trusted CA certificates in PEM. Required without `global.trusted.certificates` | `""` |
| `registerAdmin.enabled` | Registers the first administrator | `true` |
| `registerAdmin.source` | Source of the administrator certificate: `generated` or `external` | `external` |
| `registerAdmin.admin.username`, `.name`, `.surname`, `.email` | Data of the administrator | `ilm-admin`, `admin`, `admin`, `admin@ilm.local` |
| `registerAdmin.admin.description` | Description of the administrator | `ILM Admin` |
| `registerAdmin.admin.certificate` | Certificate of the administrator in PEM, without chain. Required with the source `external`. The `ilm` chart stores it in `admin-certificate-secret` | `""` |
| `registerAdmin.admin.password` | Not read by this chart | `your-strong-password` |
| `registerInternalKeycloak` | Registers the bundled Keycloak when `global.keycloak.enabled` is `true` | `true` |
| `clustering.domain` | Cluster domain | `cluster.local` |
| `platform.*` | Ports of the platform services, see [Services](#services) | |

### Messaging

Core gets the broker address from `messaging-configmap` and the credentials from the messaging Secret. The address
below is the one that the init container waits for.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `messaging.existingSecret` | Secret used instead of `messaging-secret`, see [Objects](#objects) | `""` |
| `messaging.host`, `messaging.amqp.port` | Address of the bundled broker | `messaging-service`, `5672` |
| `messaging.external.enabled` | Waits for the external broker instead of the bundled one | `false` |
| `messaging.external.host`, `messaging.external.amqp.port` | Address of the external broker | `""` |
| `messaging.virtualHost` | Virtual host of the broker | `/` |
| `messaging.timeQuality.enabled` | Time-quality messaging of Core | `false` |
| `messaging.username`, `messaging.password`, `messaging.remoteAccess` | Used only in the hash `checksum/mq-secret` | `admin`, `admin`, `false` |

### Images

The four image blocks have the same structure: `image` (Core), `curl.image` (init containers and the test Pod),
`opa.image` (`auth-opa` container) and `timeQualityMonitor.image`.

| Block | `registry` | `repository` | `name` |
|-------|------------|--------------|--------|
| `image` | `hub.omnitrustregistry.com` | `ilm` | `core` |
| `curl.image` | `hub.omnitrustregistry.com` | `ilm` | `curl` |
| `opa.image` | `hub.omnitrustregistry.com` | `ilm` | `opa` |
| `timeQualityMonitor.image` | `hub.omnitrustregistry.com` | `ilm-private` | `time-quality-monitor` |

The default `tag` of each image is in `values.yaml`.

| Parameter in each block | Description | Default |
|-------------------------|-------------|---------|
| `digest` | Digest, used instead of the tag | `""` |
| `pullPolicy` | Pull policy | `IfNotPresent` |
| `pullSecrets` | Names of pull secrets | `[]` |
| `command`, `args` | Command and arguments of the container. Not read for `curl.image` | `[]` |
| `securityContext` | Security context: non-root with a read-only root file system. `timeQualityMonitor.image` also sets user and group `10001` | see `values.yaml` |
| `resources` | Resource requests and limits | `{}` |
| `probes.*` | `liveness`, `readiness` and `startup`, each with `enabled`, `custom` and the timing values. Not in `curl.image` | see `values.yaml` |

Core runs its database migrations before it answers the startup probe. The default of
`image.probes.startup.failureThreshold` is `180`, which gives about 30 minutes. Raise it if a migration takes longer.

### Time-quality monitor

| Parameter | Description | Default |
|-----------|-------------|---------|
| `timeQualityMonitor.enabled` | Adds the `time-quality-monitor` container. The messaging of Core is a separate switch, `messaging.timeQuality.enabled` | `false` |
| `timeQualityMonitor.logging.level` | Log level of the monitor | `INFO` |
| `timeQualityMonitor.additionalEnv.*` | `variables`, `configMaps` and `secrets` for this container only. Required with `entraId` authentication | `[]` |

### Customization

These values are added to the `global` values of the same name.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `initContainers`, `sidecarContainers` | Containers added to the pod | `[]` |
| `additionalVolumes` | Volumes added to the pod | `[]` |
| `additionalVolumeMounts` | Mounts added to the `core` container | `[]` |
| `additionalPorts` | Ports added to `core-service` | `[]` |
| `additionalEnv.variables` | Environment variables of the `core` container | `[]` |
| `additionalEnv.configMaps`, `additionalEnv.secrets` | Names of ConfigMaps and Secrets read as environment variables | `[]` |

`chart-lib` is the key of the library chart that this chart depends on. It has no values.

## Development

Check the chart from the root of the `core` repository. The tests need the
[helm-unittest](https://github.com/helm-unittest/helm-unittest) plugin.

```bash
helm dependency build deploy/charts/core
helm lint deploy/charts/core
helm unittest deploy/charts/core
helm template core deploy/charts/core --set demo.enabled=true
```

### Versions

The chart `version` follows the version of Core:

| Version | Meaning |
|---------|---------|
| `X.Y.Z-develop` | Development version on `main` |
| `X.Y.Z` | Release of the image and the chart |
| `X.Y.Z-N` | Release of the chart only, for the image `X.Y.Z` |

A push to `main` that changes the chart publishes the `-develop` version and moves the floating tag `0.0.0`. A tag
publishes only a chart version without `-develop`:

- The tag `X.Y.Z` publishes the image and the chart. Before you tag, set `version` and `appVersion` in `Chart.yaml` and
  `image.tag` in `values.yaml` to `X.Y.Z`.
- The tag `X.Y.Z-N` publishes the chart and no image. Before you tag, set only `version` in `Chart.yaml` to `X.Y.Z-N`.
  `appVersion` and `image.tag` stay at `X.Y.Z`.
