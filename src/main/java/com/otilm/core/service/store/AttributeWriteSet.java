package com.otilm.core.service.store;

import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import java.util.List;
import java.util.UUID;

/**
 * Attribute content in the form its definitions store. It is valid only while each definition keeps the storage format
 * the content was prepared for.
 */
public record AttributeWriteSet(AttributeContentScope replaced, List<PreparedContent> contents) {

    public AttributeWriteSet {
        contents = List.copyOf(contents);
    }

    /** One attribute's values in the order the object holds them. */
    public record PreparedContent(UUID definitionUuid, String attributeName, StorageFormat expectedFormat,
            List<PreparedValue> values) {

        public PreparedContent {
            values = List.copyOf(values);
        }
    }

    /** The part of a definition that decides how its values are stored. */
    public record StorageFormat(int schemaVersion, AttributeContentType contentType, boolean encrypted) {

        /** A definition stored before protection levels were recorded has none, and its content is plaintext. */
        public static StorageFormat of(int schemaVersion, AttributeContentType contentType,
                ProtectionLevel protectionLevel) {
            return new StorageFormat(schemaVersion, contentType, protectionLevel == ProtectionLevel.ENCRYPTED);
        }
    }

    /**
     * A value of an encrypted definition also carries its ciphertext. Ciphertexts of equal values differ, so only the
     * plaintext shows that the object already holds the value.
     */
    public record PreparedValue(AttributeContent plaintext, String ciphertext) {

        public static PreparedValue unencrypted(AttributeContent content) {
            return new PreparedValue(content, null);
        }

        /** The value may be a secret, so it stays out of logs. */
        @Override
        public String toString() {
            return "PreparedValue[encrypted=" + (ciphertext != null) + "]";
        }
    }
}
