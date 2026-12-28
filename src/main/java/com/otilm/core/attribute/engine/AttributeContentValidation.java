package com.otilm.core.attribute.engine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.CustomAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.content.data.AttributeContentData;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.util.AttributeDefinitionUtils;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/** Checks attribute content against its definition. */
final class AttributeContentValidation {

    private static final ObjectMapper ATTRIBUTES_OBJECT_MAPPER = ObjectMapperFactory.attributeContent();

    private AttributeContentValidation() {
    }

    /**
     * Content is stored in its definition's version and read back as that version's classes, so an attribute sent in
     * another version passes every content check and then fails on the first read. A client that leaves out
     * {@code "version"} sends exactly that, since the wire format defaults it to v2.
     */
    static List<ValidationError> validateVersionsMatch(Map<String, AttributeDefinition> definitionsMapping,
            List<RequestAttribute> requestAttributes) {
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute attribute : requestAttributes) {
            AttributeDefinition definition = definitionsMapping.get(attribute.getName());
            if (definition == null || attribute.getVersion() == null
                    || attribute.getVersion().getVersion() == definition.getVersion()) {
                continue;
            }
            String expected = AttributeVersion.fromIntVersion(definition.getVersion()).getCode();
            errors
                    .add(ValidationErrorWithProblemCause
                            .naming(attribute.getName(),
                                    "Attribute {} is defined in version {} and must be sent with \"version\": \"{}\"",
                                    attribute.getName(), expected, expected));
        }
        return errors;
    }

    static List<ValidationError> validateAttributesContent(Map<String, AttributeDefinition> definitionsMapping,
            List<RequestAttribute> attributes) {
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute attribute : attributes) {
            AttributeDefinition definition = definitionsMapping.get(attribute.getName());
            if (definition == null) {
                errors
                        .add(attribute.getUuid() == null
                                ? ValidationErrorWithProblemCause
                                        .naming(attribute.getName(),
                                                "Attribute {} has no uuid and its name does not match any definition; "
                                                        + "provide the uuid of the attribute",
                                                attribute.getName())
                                : ValidationErrorWithProblemCause
                                        .naming(attribute.getName(),
                                                "Content for attribute {} is provided but definition is not found",
                                                attribute.getName()));
                continue;
            }
            try {
                validateAttributeContent(definition, attribute.getContent());
            } catch (AttributeException e) {
                errors
                        .add(new ValidationErrorWithProblemCause(
                                new ProblemCauseDto(attribute.getName(), e.getReason())));
            }

            definitionsMapping.remove(attribute.getName());
        }

        // check if there are remaining required attribute definitions that are required but not set
        for (AttributeDefinition definition : definitionsMapping.values()) {
            if (Boolean.TRUE.equals(definition.isRequired())) {
                errors
                        .add(ValidationErrorWithProblemCause
                                .naming(definition.getName(), "Content for required {} attribute {} is not provided.",
                                        definition.getType().getLabel(), definition.getName()));
            }
        }

        return errors;
    }

    static void validateAttributeContent(AttributeDefinition definition, List<? extends AttributeContent> content)
            throws AttributeException {
        boolean noContent = content == null || content.isEmpty();
        if (Boolean.TRUE.equals(definition.isRequired()) && noContent) {
            throw refusal(definition, "Attribute is required and no content is sent");
        }
        requireReadOnlyValueUnchanged(definition, content);
        if (noContent) {
            return;
        }
        for (AttributeContent item : content) {
            requireData(definition, item);
            requireItemOfClosedList(definition, item);
            validateContentData(definition, item);
        }
        validateConstraints(definition, content);
        for (AttributeContent item : content) {
            requireConvertible(definition, item);
        }
    }

    static void requireWellFormed(AttributeDefinition definition, RequestAttribute value) throws AttributeException {
        if (value.getVersion() == null || value.getVersion().getVersion() != definition.getVersion()) {
            throw refusal(definition, "Attribute content is in another version than its definition");
        }
        List<? extends AttributeContent> content = Objects.requireNonNullElse(value.getContent(), List.of());
        for (AttributeContent item : content) {
            requireData(definition, item);
            requireContentTypeOfDefinition(definition, item);
            validateContentData(definition, item);
        }
    }

    private static void requireData(AttributeDefinition definition, AttributeContent item) throws AttributeException {
        if (item == null || item.getData() == null) {
            throw refusal(definition, "Attribute content is malformed and does not contain data");
        }
    }

    /**
     * A v3 item must declare its definition's content type. A v2 item is checked by converting it to the definition's
     * content class instead.
     */
    private static void requireContentTypeOfDefinition(AttributeDefinition definition, AttributeContent item)
            throws AttributeException {
        if (item.getContentType() == null) {
            requireConvertible(definition, item);
        } else if (item.getContentType() != definition.getContentType()) {
            throw wrongContentType(definition);
        }
    }

    /** A list that is not extensible accepts only the items its definition offers. */
    private static void requireItemOfClosedList(AttributeDefinition definition, AttributeContent item)
            throws AttributeException {
        List<AttributeContent> offeredItems = definition.getDefinition().getContent();
        if (offeredItems == null || offeredItems.isEmpty()) {
            return;
        }
        boolean closedList;
        ProtectionLevel protectionLevel;
        if (definition.getDefinition() instanceof CustomAttribute customAttribute) {
            closedList = customAttribute.getProperties().isList()
                    && !customAttribute.getProperties().isExtensibleList();
            protectionLevel = customAttribute.getProperties().getProtectionLevel();
        } else if (definition.getDefinition() instanceof DataAttribute dataAttribute) {
            closedList = dataAttribute.getProperties().isList() && !dataAttribute.getProperties().isExtensibleList();
            protectionLevel = dataAttribute.getProperties().getProtectionLevel();
        } else {
            return;
        }
        if (!closedList) {
            return;
        }
        List<AttributeContent> plaintextItems = protectionLevel == ProtectionLevel.ENCRYPTED
                ? decrypted(definition, offeredItems)
                : offeredItems;
        if (plaintextItems
                .stream()
                .noneMatch(offered -> AttributeContentProtection.attributeContentEquals(offered, item))) {
            throw refusal(definition, "Attribute content item is not part of predefined list");
        }
    }

    private static List<AttributeContent> decrypted(AttributeDefinition definition, List<AttributeContent> items) {
        return IntStream
                .range(0, items.size())
                .mapToObj(i -> AttributeVersionHelper
                        .decryptContent(items.get(i), definition.getVersion(), definition.getContentType(),
                                definition.getEncryptedData().get(i)))
                .toList();
    }

    private static void validateConstraints(AttributeDefinition definition, List<? extends AttributeContent> content)
            throws AttributeException {
        List<ValidationError> errors = AttributeDefinitionUtils
                .validateConstraints(definition.getDefinition(), content);
        if (!errors.isEmpty()) {
            throw refusal(definition,
                    errors.stream().map(ValidationError::getErrorDescription).collect(Collectors.joining(" \n")));
        }
    }

    private static void requireConvertible(AttributeDefinition definition, AttributeContent item)
            throws AttributeException {
        try {
            Class<?> contentTypeClass = definition.getVersion() == 3
                    ? item.getClass()
                    : definition.getContentType().getContentV2Class();
            ATTRIBUTES_OBJECT_MAPPER.convertValue(item, contentTypeClass);
        } catch (IllegalArgumentException e) {
            throw wrongContentType(definition);
        }
    }

    private static void validateContentData(AttributeDefinition definition, AttributeContent item)
            throws AttributeException {
        Class<?> dataClass = definition.getContentType().getContentDataClass();
        if (!AttributeContentData.class.isAssignableFrom(dataClass)) {
            return;
        }
        try {
            AttributeContentData data = (AttributeContentData) ATTRIBUTES_OBJECT_MAPPER
                    .convertValue(item.getData(), dataClass);
            data.validate();
        } catch (ValidationException e) {
            throw refusal(definition, e.getMessage());
        } catch (IllegalArgumentException e) {
            throw refusal(definition, "Malformed attribute content data: " + e.getMessage());
        }
    }

    private static void requireReadOnlyValueUnchanged(AttributeDefinition definition,
            List<? extends AttributeContent> content) throws AttributeException {
        if (!Boolean.TRUE.equals(definition.isReadOnly())) {
            return;
        }
        Object definitionContent = definition.getDefinition().getContent();
        if (content == null || !content.equals(definitionContent)) {
            throw refusal(definition, "Wrong value of read only attribute " + definition.getLabel());
        }
    }

    private static AttributeException wrongContentType(AttributeDefinition definition) {
        return refusal(definition,
                "Wrong content for attribute of content type " + definition.getContentType().getLabel());
    }

    private static AttributeException refusal(AttributeDefinition definition, String reason) {
        return new AttributeException(reason, definition.getUuid().toString(), definition.getName(),
                definition.getType(), Objects.toString(definition.getConnectorUuid(), null));
    }
}
