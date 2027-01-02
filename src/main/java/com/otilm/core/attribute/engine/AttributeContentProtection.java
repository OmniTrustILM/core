package com.otilm.core.attribute.engine;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.AttributeContentData;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import java.time.DateTimeException;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Encrypts and decrypts the values of definitions whose protection level asks for it. */
public final class AttributeContentProtection {

    private static final Logger logger = LoggerFactory.getLogger(AttributeContentProtection.class);

    private static final ObjectMapper ATTRIBUTES_OBJECT_MAPPER = ObjectMapperFactory.attributeContent();

    private AttributeContentProtection() {
    }

    static String encryptAttributeContent(AttributeDefinition attributeDefinition,
            AttributeContent attributeContentItem) throws AttributeException {
        String plaintext = plaintextOf(attributeDefinition, attributeContentItem);
        return SecretsUtil.encryptAndEncodeSecretString(plaintext, SecretEncodingVersion.V1);
    }

    static String plaintextOf(AttributeDefinition attributeDefinition, AttributeContent attributeContentItem)
            throws AttributeException {
        if (!AttributeContentData.class.isAssignableFrom(attributeDefinition.getContentType().getContentDataClass())) {
            return attributeContentItem.getData().toString();
        }
        try {
            return ATTRIBUTES_OBJECT_MAPPER.writeValueAsString(attributeContentItem.getData());
        } catch (JsonProcessingException e) {
            throw new AttributeException("Error encrypting attribute content data: " + e.getMessage(),
                    Objects.toString(attributeDefinition.getUuid(), null), attributeDefinition.getName(),
                    attributeDefinition.getType(),
                    attributeDefinition.getConnectorUuid() == null
                            ? null
                            : attributeDefinition.getConnectorUuid().toString());
        }
    }

    /**
     * Returns the content item as stored, or the decrypted item when the definition's protection level put ciphertext
     * alongside the stored placeholder. A ciphertext that cannot be decoded, decrypted or parsed (corrupt value, wrong
     * encryption key) degrades to the stored placeholder — whose {@code data} is null, so callers treat it as malformed
     * — instead of failing the whole read. Only those failure types are degraded; unexpected runtime errors propagate.
     */
    public static AttributeContent decryptedContentItem(AttributeContent contentItem, int version,
            AttributeContentType contentType, String encryptedContent, String context) {
        if (encryptedContent == null) {
            return contentItem;
        }
        try {
            return AttributeVersionHelper.decryptContent(contentItem, version, contentType, encryptedContent);
        } catch (IllegalArgumentException | IllegalStateException | DateTimeException e) {
            logger
                    .warn("Failed to decrypt content item with reference {} of {}; returning placeholder without data",
                            contentItem.getReference(), context, e);
            return contentItem;
        }
    }

    public static String contentContext(String attributeName, Resource objectType, UUID objectUuid) {
        return "attribute " + attributeName + " for " + objectType + " " + objectUuid;
    }

    public static boolean attributeContentEquals(AttributeContent content1, AttributeContent content2) {
        return Objects.equals(content1.getReference(), content2.getReference())
                && Objects.equals(content1.getData(), content2.getData())
                && Objects.equals(content1.getContentType(), content2.getContentType());
    }
}
