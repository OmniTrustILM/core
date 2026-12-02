package com.otilm.core.client;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.clients.AttributeApiClient;
import com.otilm.api.clients.AuthorityInstanceApiClient;
import com.otilm.api.clients.CertificateApiClient;
import com.otilm.api.clients.ComplianceApiClient;
import com.otilm.api.clients.ConnectorApiClient;
import com.otilm.api.clients.DiscoveryApiClient;
import com.otilm.api.clients.EndEntityApiClient;
import com.otilm.api.clients.EndEntityProfileApiClient;
import com.otilm.api.clients.EntityInstanceApiClient;
import com.otilm.api.clients.HealthApiClient;
import com.otilm.api.clients.LocationApiClient;
import com.otilm.api.clients.NotificationInstanceApiClient;
import com.otilm.api.clients.cryptography.CryptographicOperationsApiClient;
import com.otilm.api.clients.cryptography.KeyManagementApiClient;
import com.otilm.api.clients.cryptography.TokenInstanceApiClient;
import com.otilm.api.clients.mq.ProxyClient;
import com.otilm.api.clients.signing.SignatureFormattingApiClient;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.interfaces.client.v1.AttributeSyncApiClient;
import com.otilm.api.interfaces.client.v1.AuthorityInstanceSyncApiClient;
import com.otilm.api.interfaces.client.v1.ConnectorSyncApiClient;
import com.otilm.api.interfaces.client.v1.CryptographicOperationsSyncApiClient;
import com.otilm.api.interfaces.client.v1.DiscoverySyncApiClient;
import com.otilm.api.interfaces.client.v1.EndEntityProfileSyncApiClient;
import com.otilm.api.interfaces.client.v1.EndEntitySyncApiClient;
import com.otilm.api.interfaces.client.v1.EntityInstanceSyncApiClient;
import com.otilm.api.interfaces.client.v1.KeyManagementSyncApiClient;
import com.otilm.api.interfaces.client.v1.LocationSyncApiClient;
import com.otilm.api.interfaces.client.v1.NotificationInstanceSyncApiClient;
import com.otilm.api.interfaces.client.v1.TokenInstanceSyncApiClient;
import com.otilm.api.interfaces.client.v1.signing.SignatureFormattingSyncApiClient;
import com.otilm.api.interfaces.client.v2.AttributesSyncApiClient;
import com.otilm.api.interfaces.client.v2.CertificateSyncApiClient;
import com.otilm.api.interfaces.client.v2.ComplianceSyncApiClient;
import com.otilm.api.interfaces.client.v2.HealthSyncApiClient;
import com.otilm.api.interfaces.client.v2.InfoSyncApiClient;
import com.otilm.api.interfaces.client.v2.KeySyncApiClient;
import com.otilm.api.interfaces.client.v2.MetricsSyncApiClient;
import com.otilm.api.interfaces.client.v2.TokenSyncApiClient;
import com.otilm.api.interfaces.client.v3.AuthoritySyncApiClient;
import com.otilm.api.model.core.proxy.ProxyDto;
import com.otilm.core.service.v2.ConnectorInternalService;
import jakarta.annotation.PostConstruct;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;
import org.springframework.util.ClassUtils;

/**
 * Factory that returns appropriate API client (REST or MQ) based on connector configuration.
 *
 * <p>
 * This factory centralizes the logic for choosing between REST and MQ-based communication with connectors. A connector
 * without a proxy gets the REST client, and a proxied one gets the MQ client. When Core has no MQ client for a proxied
 * connector's call, the call is refused while proxy messaging is enabled and goes to the connector directly while it is
 * disabled.
 * </p>
 *
 * <p>
 * Usage example:
 * </p>
 *
 * <pre>
 * {@code
 * AttributeSyncApiClient client = connectorApiFactory.getAttributeApiClient(connectorDto);
 * client.listAttributeDefinitions(connectorDto, functionGroup, kind);
 * }
 * </pre>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ConnectorApiFactory {

    // REST clients (always available)
    private final AttributeApiClient restAttributeApiClient;
    private final AuthorityInstanceApiClient restAuthorityInstanceApiClient;
    private final CertificateApiClient restCertificateApiClient;
    private final ConnectorApiClient restConnectorApiClient;
    private final DiscoveryApiClient restDiscoveryApiClient;
    private final EndEntityApiClient restEndEntityApiClient;
    private final EndEntityProfileApiClient restEndEntityProfileApiClient;
    private final EntityInstanceApiClient restEntityInstanceApiClient;
    private final HealthApiClient restHealthApiClient;
    private final LocationApiClient restLocationApiClient;
    private final NotificationInstanceApiClient restNotificationInstanceApiClient;
    private final TokenInstanceApiClient restTokenInstanceApiClient;
    private final KeyManagementApiClient restKeyManagementApiClient;
    private final CryptographicOperationsApiClient restCryptographicOperationsApiClient;
    private final com.otilm.api.clients.v2.AttributesApiClient restAttributesApiClientV2;
    private final com.otilm.api.clients.v2.CertificateApiClient restCertificateApiClientV2;
    private final ComplianceApiClient restComplianceApiClient;
    private final com.otilm.api.clients.v2.ComplianceApiClient restComplianceApiClientV2;
    private final com.otilm.api.clients.v2.HealthApiClient restHealthApiClientV2;
    private final com.otilm.api.clients.v2.InfoApiClient restInfoApiClientV2;
    private final com.otilm.api.clients.v2.MetricsApiClient restMetricsApiClientV2;
    private final com.otilm.api.clients.v3.CertificateApiClient restCertificateApiClientV3;
    private final com.otilm.api.clients.v3.AuthorityApiClient restAuthorityApiClientV3;
    private final com.otilm.api.clients.cryptography.v2.TokenApiClient restTokenInstanceApiClientV2;
    private final com.otilm.api.clients.cryptography.v2.KeyApiClient restKeyManagementApiClientV2;
    private final com.otilm.api.clients.discovery.v2.DiscoveryApiClient restDiscoveryApiClientV2;

    // Present only when proxy messaging is enabled
    private final Optional<ProxyClient> proxyClient;

    // MQ clients (optional - Spring injects Optional.empty() if bean is missing)
    private final Optional<com.otilm.api.clients.mq.AttributeApiClient> mqAttributeApiClient;
    private final Optional<com.otilm.api.clients.mq.AuthorityInstanceApiClient> mqAuthorityInstanceApiClient;
    private final Optional<com.otilm.api.clients.mq.CertificateApiClient> mqCertificateApiClient;
    private final Optional<com.otilm.api.clients.mq.ConnectorApiClient> mqConnectorApiClient;
    private final Optional<com.otilm.api.clients.mq.DiscoveryApiClient> mqDiscoveryApiClient;
    private final Optional<com.otilm.api.clients.mq.EndEntityApiClient> mqEndEntityApiClient;
    private final Optional<com.otilm.api.clients.mq.EndEntityProfileApiClient> mqEndEntityProfileApiClient;
    private final Optional<com.otilm.api.clients.mq.EntityInstanceApiClient> mqEntityInstanceApiClient;
    private final Optional<com.otilm.api.clients.mq.HealthApiClient> mqHealthApiClient;
    private final Optional<com.otilm.api.clients.mq.LocationApiClient> mqLocationApiClient;
    private final Optional<com.otilm.api.clients.mq.NotificationInstanceApiClient> mqNotificationInstanceApiClient;
    private final Optional<com.otilm.api.clients.mq.TokenInstanceApiClient> mqTokenInstanceApiClient;
    private final Optional<com.otilm.api.clients.mq.KeyManagementApiClient> mqKeyManagementApiClient;
    private final Optional<com.otilm.api.clients.mq.CryptographicOperationsApiClient> mqCryptographicOperationsApiClient;
    private final Optional<com.otilm.api.clients.mq.v2.AttributesApiClient> mqAttributesApiClientV2;
    private final Optional<com.otilm.api.clients.mq.v2.CertificateApiClient> mqCertificateApiClientV2;
    private final Optional<com.otilm.api.clients.mq.ComplianceApiClient> mqComplianceApiClient;
    private final Optional<com.otilm.api.clients.mq.v2.ComplianceApiClient> mqComplianceApiClientV2;
    private final Optional<com.otilm.api.clients.mq.v2.HealthApiClient> mqHealthApiClientV2;
    private final Optional<com.otilm.api.clients.mq.v2.InfoApiClient> mqInfoApiClientV2;
    private final Optional<com.otilm.api.clients.mq.v2.MetricsApiClient> mqMetricsApiClientV2;
    private final Optional<com.otilm.api.clients.mq.v3.CertificateApiClient> mqCertificateApiClientV3;
    private final Optional<com.otilm.api.clients.mq.v3.AuthorityApiClient> mqAuthorityApiClientV3;
    private final Optional<com.otilm.api.clients.mq.v2.TokenApiClient> mqTokenInstanceApiClientV2;
    private final Optional<com.otilm.api.clients.mq.v2.KeyApiClient> mqKeyManagementApiClientV2;
    private final Optional<com.otilm.api.clients.mq.discovery.v2.DiscoveryApiClient> mqDiscoveryApiClientV2;

    // Signing clients
    private final SignatureFormattingApiClient restSignatureFormattingApiClient;
    private final Optional<com.otilm.api.clients.mq.signing.SignatureFormattingApiClient> mqSignatureFormattingApiClient;
    private final com.otilm.api.clients.signing.v2.SignatureFormattingApiClient restSignatureFormattingApiClientV2;
    private final Optional<com.otilm.api.clients.mq.signing.v2.SignatureFormattingApiClient> mqSignatureFormattingApiClientV2;
    private final com.otilm.api.clients.signing.v2.ContentSigningApiClient restContentSigningApiClientV2;
    private final Optional<com.otilm.api.clients.mq.signing.v2.ContentSigningApiClient> mqContentSigningApiClientV2;

    // Vault/Secret clients
    private final com.otilm.api.clients.secret.VaultApiClient restVaultApiClient;
    private final Optional<com.otilm.api.clients.mq.secret.VaultApiClient> mqVaultApiClient;
    private final com.otilm.api.clients.secret.SecretApiClient restSecretApiClient;

    private ConnectorInternalService connectorService;

    @Autowired
    public void setConnectorService(@Lazy ConnectorInternalService connectorService) {
        this.connectorService = connectorService;
    }

    @PostConstruct
    void logInitialization() {
        log
                .info("ConnectorApiFactory initialized. MQ clients available: attribute={}, attributesV2={}, authorityInstance={}, certificate={}, certificateV2={}, certificateV3={}, authorityV3={}, compliance={}, complianceV2={}, connector={}, discovery={}, discoveryV2={}, endEntity={}, endEntityProfile={}, entityInstance={}, health={}, healthV2={}, infoV2={}, location={}, metricsV2={}, notificationInstance={}, tokenInstance={}, tokenV2={}, keyManagement={}, keyManagementV2={}, cryptographicOperations={}, signatureFormatting={}, signatureFormattingV2={}, contentSigningV2={}, vault={}, secret(REST-only)={}",
                        mqAttributeApiClient.isPresent(), mqAttributesApiClientV2.isPresent(),
                        mqAuthorityInstanceApiClient.isPresent(), mqCertificateApiClient.isPresent(),
                        mqCertificateApiClientV2.isPresent(), mqCertificateApiClientV3.isPresent(),
                        mqAuthorityApiClientV3.isPresent(), mqComplianceApiClient.isPresent(),
                        mqComplianceApiClientV2.isPresent(), mqConnectorApiClient.isPresent(),
                        mqDiscoveryApiClient.isPresent(), mqDiscoveryApiClientV2.isPresent(),
                        mqEndEntityApiClient.isPresent(), mqEndEntityProfileApiClient.isPresent(),
                        mqEntityInstanceApiClient.isPresent(), mqHealthApiClient.isPresent(),
                        mqHealthApiClientV2.isPresent(), mqInfoApiClientV2.isPresent(), mqLocationApiClient.isPresent(),
                        mqMetricsApiClientV2.isPresent(), mqNotificationInstanceApiClient.isPresent(),
                        mqTokenInstanceApiClient.isPresent(), mqTokenInstanceApiClientV2.isPresent(),
                        mqKeyManagementApiClient.isPresent(), mqKeyManagementApiClientV2.isPresent(),
                        mqCryptographicOperationsApiClient.isPresent(), mqSignatureFormattingApiClient.isPresent(),
                        mqSignatureFormattingApiClientV2.isPresent(), mqContentSigningApiClientV2.isPresent(),
                        mqVaultApiClient.isPresent(), true);
    }

    /**
     * Shared within {@code com.otilm.core.client} so version-specific client holders such as
     * {@link CryptographyV2ApiClients} reuse the proxy selection rule instead of duplicating it.
     */
    <T> T getClient(ApiClientConnectorInfo connector, T restClient, Optional<? extends T> mqClient) {
        Objects.requireNonNull(connector, "connector must not be null");
        return selectClient(connector, proxyClient.isPresent(), restClient, mqClient);
    }

    /**
     * A proxied connector is often reachable only through its proxy, so with proxy messaging enabled a missing MQ
     * client is refused rather than replaced by a direct call. With proxy messaging disabled no call can go through a
     * proxy, and the connector is called directly.
     */
    static <T> T selectClient(ApiClientConnectorInfo connector, boolean proxyMessagingEnabled, T restClient,
            Optional<? extends T> mqClient) {
        ProxyDto proxy = connector.getProxy();
        if (!isProxied(proxy)) {
            return restClient;
        }
        if (mqClient.isPresent()) {
            log.debug("Using MQ client for connector {} via proxy {}", connector.getName(), proxy.getCode());
            return mqClient.get();
        }
        if (proxyMessagingEnabled) {
            log
                    .error("Core has no proxy client for {}, so it refuses to call proxied connector {} directly",
                            ClassUtils.getUserClass(restClient).getName(), connector.getName());
            throw new NotSupportedException("Connector " + connector.getName() + " is reached through proxy "
                    + proxy.getCode() + ", but Core cannot send this request through a proxy.");
        }
        return restClient;
    }

    public AttributeSyncApiClient getAttributeApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restAttributeApiClient, mqAttributeApiClient);
    }

    public ConnectorSyncApiClient getConnectorApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restConnectorApiClient, mqConnectorApiClient);
    }

    public com.otilm.api.interfaces.client.v1.HealthSyncApiClient getHealthApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restHealthApiClient, mqHealthApiClient);
    }

    public DiscoverySyncApiClient getDiscoveryApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restDiscoveryApiClient, mqDiscoveryApiClient);
    }

    public EndEntityProfileSyncApiClient getEndEntityProfileApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restEndEntityProfileApiClient, mqEndEntityProfileApiClient);
    }

    public com.otilm.api.interfaces.client.v1.CertificateSyncApiClient getCertificateApiClient(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restCertificateApiClient, mqCertificateApiClient);
    }

    public AuthorityInstanceSyncApiClient getAuthorityInstanceApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restAuthorityInstanceApiClient, mqAuthorityInstanceApiClient);
    }

    public EntityInstanceSyncApiClient getEntityInstanceApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restEntityInstanceApiClient, mqEntityInstanceApiClient);
    }

    public LocationSyncApiClient getLocationApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restLocationApiClient, mqLocationApiClient);
    }

    public TokenInstanceSyncApiClient getTokenInstanceApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restTokenInstanceApiClient, mqTokenInstanceApiClient);
    }

    public TokenSyncApiClient getTokenInstanceApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restTokenInstanceApiClientV2, mqTokenInstanceApiClientV2);
    }

    public KeyManagementSyncApiClient getKeyManagementApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restKeyManagementApiClient, mqKeyManagementApiClient);
    }

    public KeySyncApiClient getKeyManagementApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restKeyManagementApiClientV2, mqKeyManagementApiClientV2);
    }

    public CryptographicOperationsSyncApiClient getCryptographicOperationsApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restCryptographicOperationsApiClient, mqCryptographicOperationsApiClient);
    }

    /**
     * UUID-keyed overload for call sites that need to route an API client but never use the connector DTO themselves.
     */
    public CryptographicOperationsSyncApiClient getCryptographicOperationsApiClient(UUID connectorUuid)
            throws NotFoundException {
        return getCryptographicOperationsApiClient(connectorService.getConnectorForApiClient(connectorUuid));
    }

    public AttributesSyncApiClient getAttributesApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restAttributesApiClientV2, mqAttributesApiClientV2);
    }

    public CertificateSyncApiClient getCertificateApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restCertificateApiClientV2, mqCertificateApiClientV2);
    }

    public com.otilm.api.interfaces.client.v1.ComplianceSyncApiClient getComplianceApiClient(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restComplianceApiClient, mqComplianceApiClient);
    }

    public ComplianceSyncApiClient getComplianceApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restComplianceApiClientV2, mqComplianceApiClientV2);
    }

    public HealthSyncApiClient getHealthApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restHealthApiClientV2, mqHealthApiClientV2);
    }

    public InfoSyncApiClient getInfoApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restInfoApiClientV2, mqInfoApiClientV2);
    }

    public MetricsSyncApiClient getMetricsApiClientV2(ApiClientConnectorInfo connector) {
        return getClient(connector, restMetricsApiClientV2, mqMetricsApiClientV2);
    }

    public EndEntitySyncApiClient getEndEntityApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restEndEntityApiClient, mqEndEntityApiClient);
    }

    public NotificationInstanceSyncApiClient getNotificationInstanceApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restNotificationInstanceApiClient, mqNotificationInstanceApiClient);
    }

    public SignatureFormattingSyncApiClient getTimestampingFormattingApiClient(ApiClientConnectorInfo connector) {
        return getClient(connector, restSignatureFormattingApiClient, mqSignatureFormattingApiClient);
    }

    public com.otilm.api.interfaces.client.v2.signing.SignatureFormattingSyncApiClient getSignatureFormattingApiClientV2(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restSignatureFormattingApiClientV2, mqSignatureFormattingApiClientV2);
    }

    public com.otilm.api.interfaces.client.v2.signing.ContentSigningSyncApiClient getContentSigningApiClientV2(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restContentSigningApiClientV2, mqContentSigningApiClientV2);
    }

    public com.otilm.api.interfaces.client.v1.secret.VaultSyncApiClient getVaultApiClient(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restVaultApiClient, mqVaultApiClient);
    }

    public com.otilm.api.clients.secret.SecretApiClient getSecretApiClient(ApiClientConnectorInfo connector) {
        // Interfaces has no MQ secret client
        return getClient(connector, restSecretApiClient, Optional.empty());
    }

    public com.otilm.api.interfaces.client.v3.CertificateSyncApiClient getCertificateApiClientV3(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restCertificateApiClientV3, mqCertificateApiClientV3);
    }

    public AuthoritySyncApiClient getAuthorityInstanceApiClientV3(ApiClientConnectorInfo connector) {
        return getClient(connector, restAuthorityApiClientV3, mqAuthorityApiClientV3);
    }

    public com.otilm.api.interfaces.client.v2.DiscoverySyncApiClient getDiscoveryApiClientV2(
            ApiClientConnectorInfo connector) {
        return getClient(connector, restDiscoveryApiClientV2, mqDiscoveryApiClientV2);
    }

    private static boolean isProxied(ProxyDto proxy) {
        return proxy != null && proxy.getCode() != null && !proxy.getCode().isBlank();
    }

}
