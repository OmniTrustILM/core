package com.otilm.core.messaging.proxy;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.clients.BaseApiClient;
import com.otilm.api.clients.mq.model.ConnectorAuth;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.common.attribute.v2.content.FileAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.SecretAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.core.connector.AuthType;
import com.otilm.core.util.AttributeDefinitionUtils;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Converts ConnectorDto authentication information to proxy message format. Maps ILM auth types and attributes to the
 * proxy's expected ConnectorAuth structure.
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "proxy.enabled", havingValue = "true")
public class ConnectorAuthConverter {

    /**
     * Convert ConnectorDto authentication to proxy ConnectorAuth format.
     *
     * @param connector The connector with auth configuration
     * @return ConnectorAuth for proxy message
     */
    public ConnectorAuth convert(ApiClientConnectorInfo connector) {
        AuthType authType = connector.getAuthType();

        // Default to NONE for backward compatibility
        if (authType == null) {
            log.debug("No auth type specified for connector, using NONE");
            return ConnectorAuth.builder().type("NONE").attributes(Map.of()).build();
        }

        List<ResponseAttribute> authAttributes = connector.getAuthAttributes();

        return switch (authType) {
            case NONE -> ConnectorAuth.builder().type("NONE").attributes(Map.of()).build();

            case BASIC -> convertBasicAuth(authAttributes);

            case API_KEY -> convertApiKeyAuth(authAttributes);

            case CERTIFICATE -> convertCertificateAuth(authAttributes);

            case JWT -> throw new UnsupportedOperationException("JWT authentication not yet implemented");
        };
    }

    /**
     * Convert BASIC authentication.
     */
    private ConnectorAuth convertBasicAuth(List<ResponseAttribute> authAttributes) {
        StringAttributeContentV2 username = readContent(BaseApiClient.ATTRIBUTE_USERNAME, authAttributes,
                StringAttributeContentV2.class);
        SecretAttributeContentV2 password = readContent(BaseApiClient.ATTRIBUTE_PASSWORD, authAttributes,
                SecretAttributeContentV2.class);

        Map<String, Object> attributes = new HashMap<>();
        if (username != null && username.getData() != null) {
            attributes.put("username", username.getData());
        }
        if (password != null && password.getData() != null) {
            attributes.put("password", password.getData().getSecret());
        }

        log
                .debug("Converted BASIC auth with username: {}",
                        username != null && username.getData() != null ? "present" : "absent");

        return ConnectorAuth.builder().type("BASIC").attributes(attributes).build();
    }

    /**
     * Convert API_KEY authentication.
     */
    private ConnectorAuth convertApiKeyAuth(List<ResponseAttribute> authAttributes) {
        StringAttributeContentV2 apiKeyHeader = readContent(BaseApiClient.ATTRIBUTE_API_KEY_HEADER, authAttributes,
                StringAttributeContentV2.class);
        SecretAttributeContentV2 apiKey = readContent(BaseApiClient.ATTRIBUTE_API_KEY, authAttributes,
                SecretAttributeContentV2.class);

        Map<String, Object> attributes = new HashMap<>();
        if (apiKeyHeader != null && apiKeyHeader.getData() != null) {
            attributes.put("headerName", apiKeyHeader.getData());
        }
        if (apiKey != null && apiKey.getData() != null) {
            attributes.put("apiKey", apiKey.getData().getSecret());
        }

        log.debug("Converted API_KEY auth with header: {}", apiKeyHeader != null ? apiKeyHeader.getData() : "null");

        return ConnectorAuth.builder().type("API_KEY").attributes(attributes).build();
    }

    /**
     * Convert CERTIFICATE (mTLS) authentication. The proxy expects base64-encoded keystore and truststore in PKCS12
     * format.
     */
    private ConnectorAuth convertCertificateAuth(List<ResponseAttribute> authAttributes) {
        Map<String, Object> attributes = new HashMap<>();

        // Keystore (client certificate + private key)
        FileAttributeContentV2 keyStoreData = readContent(BaseApiClient.ATTRIBUTE_KEYSTORE, authAttributes,
                FileAttributeContentV2.class);
        if (keyStoreData != null && keyStoreData.getData() != null && keyStoreData.getData().getContent() != null) {
            attributes.put("keystore", keyStoreData.getData().getContent());
        }

        SecretAttributeContentV2 keyStorePassword = readContent(BaseApiClient.ATTRIBUTE_KEYSTORE_PASSWORD,
                authAttributes, SecretAttributeContentV2.class);
        if (keyStorePassword != null && keyStorePassword.getData() != null) {
            attributes.put("keystorePassword", keyStorePassword.getData().getSecret());
        }

        // Truststore (CA certificates)
        FileAttributeContentV2 trustStoreData = readContent(BaseApiClient.ATTRIBUTE_TRUSTSTORE, authAttributes,
                FileAttributeContentV2.class);
        if (trustStoreData != null && trustStoreData.getData() != null
                && trustStoreData.getData().getContent() != null) {
            attributes.put("truststore", trustStoreData.getData().getContent());
        }

        SecretAttributeContentV2 trustStorePassword = readContent(BaseApiClient.ATTRIBUTE_TRUSTSTORE_PASSWORD,
                authAttributes, SecretAttributeContentV2.class);
        if (trustStorePassword != null && trustStorePassword.getData() != null) {
            attributes.put("truststorePassword", trustStorePassword.getData().getSecret());
        }

        log
                .debug("Converted CERTIFICATE auth with keystore: {}, truststore: {}",
                        keyStoreData != null ? "present" : "absent", trustStoreData != null ? "present" : "absent");

        return ConnectorAuth.builder().type("CERTIFICATE").attributes(attributes).build();
    }

    /** Reads the first content item as its own type, because stored attributes come back with generic content. */
    private static <T> T readContent(String name, List<ResponseAttribute> authAttributes, Class<T> contentClass) {
        List<T> content;
        try {
            content = AttributeDefinitionUtils
                    .getAttributeContent(name, Objects.requireNonNull(authAttributes), contentClass);
        } catch (IllegalArgumentException e) {
            // the cause is left out because its message quotes the content, which can be a secret
            throw new IllegalArgumentException("Authentication attribute %s has malformed content".formatted(name));
        }
        return content == null || content.isEmpty() ? null : content.getFirst();
    }
}
