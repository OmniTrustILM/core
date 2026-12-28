package com.otilm.core.attribute.engine;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.store.AttributeContentScope;
import com.otilm.core.service.store.AttributeWriteSet;
import com.otilm.core.service.store.AttributeWriteSet.PreparedContent;
import com.otilm.core.service.store.AttributeWriteSet.PreparedValue;
import com.otilm.core.service.store.AttributeWriteSet.StorageFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Turns the attribute content a caller sends into an {@link AttributeWriteSet}, before anything is written. Resolves
 * the attribute definitions, checks the attribute content and the caller's permissions, and encrypts what its
 * definition protects.
 */
@Component
public class AttributeContentPreparer {

    private static final Logger logger = LoggerFactory.getLogger(AttributeContentPreparer.class);

    private final AttributeDefinitionRepository attributeDefinitionRepository;
    private final DataAttributeDefinitionLookup dataAttributeDefinitionLookup;
    private final CustomAttributeValidation customAttributeValidation;

    public AttributeContentPreparer(AttributeDefinitionRepository attributeDefinitionRepository,
            DataAttributeDefinitionLookup dataAttributeDefinitionLookup,
            CustomAttributeValidation customAttributeValidation) {
        this.attributeDefinitionRepository = attributeDefinitionRepository;
        this.dataAttributeDefinitionLookup = dataAttributeDefinitionLookup;
        this.customAttributeValidation = customAttributeValidation;
    }

    /** Prepares data attribute content that replaces the given scope. */
    public AttributeWriteSet prepareData(UUID connectorUuid, List<RequestAttribute> requestAttributes,
            AttributeContentScope replaced) throws ValidationException, AttributeException {
        List<PreparedContent> contents = new ArrayList<>();
        for (RequestAttribute requestAttribute : emptyIfNull(requestAttributes)) {
            AttributeDefinition definition = dataAttributeDefinitionLookup.require(connectorUuid, requestAttribute);
            addValidated(contents, definition, requestAttribute.getContent());
        }
        return new AttributeWriteSet(replaced, contents);
    }

    /**
     * Prepares values a connector reports about an object, which a {@link AttributeEngine.ReportedValuesChecker} has
     * already checked.
     */
    public AttributeWriteSet prepareReportedData(UUID connectorUuid, List<RequestAttribute> values,
            AttributeContentScope replaced) throws AttributeException {
        List<PreparedContent> contents = new ArrayList<>();
        for (RequestAttribute value : values) {
            Optional<AttributeDefinition> definition = dataAttributeDefinitionLookup.find(connectorUuid, value);
            List<? extends AttributeContent> contentItems = value.getContent();
            if (definition.isEmpty()) {
                logger
                        .warn("Reported value of attribute {} is dropped: its definition was removed meanwhile",
                                value.getName());
            } else if (contentItems != null && !contentItems.isEmpty()) {
                contents.add(protect(definition.get(), inDefinitionVersion(definition.get(), contentItems)));
            }
        }
        return new AttributeWriteSet(replaced, contents);
    }

    /** Prepares a metadata attribute's content. With {@code overwrite}, it replaces the attribute's stored values. */
    public AttributeWriteSet prepareMetadata(AttributeDefinition definition, List<AttributeContent> contentItems,
            boolean overwrite) throws AttributeException {
        List<PreparedContent> contents = new ArrayList<>();
        addValidated(contents, definition, contentItems);
        return new AttributeWriteSet(overwrite
                ? new AttributeContentScope.OfDefinition(definition.getUuid())
                : new AttributeContentScope.Nothing(), contents);
    }

    /**
     * Prepares custom attribute content that replaces everything the caller may change.
     *
     * @param securityResourceFilter the custom attributes the caller may change, or {@code null} for all
     */
    public AttributeWriteSet prepareCustom(Resource objectType, List<RequestAttribute> requestAttributes,
            SecurityResourceFilter securityResourceFilter)
            throws ValidationException, NotFoundException, AttributeException {
        customAttributeValidation.validateWritableContent(objectType, requestAttributes, securityResourceFilter);

        boolean unrestricted = isUnrestricted(securityResourceFilter);
        List<PreparedContent> contents = new ArrayList<>();
        for (RequestAttribute requestAttribute : emptyIfNull(requestAttributes)) {
            AttributeDefinition definition = requireCustomDefinition(requestAttribute.getName());
            CustomAttributeValidation.requireUpdatePermission(securityResourceFilter, definition);
            addValidated(contents, definition,
                    unrestricted ? contentInV3(requestAttribute) : requestAttribute.getContent());
        }
        return new AttributeWriteSet(changeableCustomContent(securityResourceFilter), contents);
    }

    /**
     * Prepares the content of one custom attribute, found by its definition's UUID or else by its name. Empty content
     * clears the attribute.
     */
    public AttributeWriteSet prepareCustomAttribute(Resource objectType, UUID definitionUuid, String attributeName,
            List<? extends AttributeContent> attributeContentItems, SecurityResourceFilter securityResourceFilter)
            throws NotFoundException, AttributeException {
        AttributeDefinition definition = definitionUuid == null
                ? requireCustomDefinition(attributeName)
                : attributeDefinitionRepository
                        .findByUuid(definitionUuid)
                        .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, definitionUuid.toString()));
        customAttributeValidation.requireWritable(objectType, definition, securityResourceFilter);

        List<PreparedContent> contents = new ArrayList<>();
        if (attributeContentItems != null && !attributeContentItems.isEmpty()) {
            addValidated(contents, definition,
                    AttributeVersionHelper.getBaseAttributeContentV3s(attributeContentItems, definition));
        }
        return new AttributeWriteSet(new AttributeContentScope.OfDefinition(definition.getUuid()), contents);
    }

    /** What a caller with the given permissions replaces when writing all custom attributes of an object. */
    static AttributeContentScope changeableCustomContent(SecurityResourceFilter securityResourceFilter) {
        if (isUnrestricted(securityResourceFilter)) {
            return new AttributeContentScope.OfType(AttributeType.CUSTOM);
        }
        if (!securityResourceFilter.areOnlySpecificObjectsAllowed()) {
            return new AttributeContentScope.OfOtherDefinitionsAcrossAllVersions(AttributeType.CUSTOM,
                    securityResourceFilter.getForbiddenObjects());
        }
        // A read of custom content marks an empty allow-list with a null element.
        List<UUID> allowed = securityResourceFilter.getAllowedObjects().stream().filter(Objects::nonNull).toList();
        return allowed.isEmpty()
                ? new AttributeContentScope.Nothing()
                : new AttributeContentScope.OfDefinitionsAcrossAllVersions(AttributeType.CUSTOM, allowed);
    }

    private static boolean isUnrestricted(SecurityResourceFilter securityResourceFilter) {
        return securityResourceFilter == null || securityResourceFilter.allowsEveryObject();
    }

    private AttributeDefinition requireCustomDefinition(String name) throws NotFoundException {
        return attributeDefinitionRepository
                .findByTypeAndName(AttributeType.CUSTOM, name)
                .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, name));
    }

    private static List<RequestAttribute> emptyIfNull(List<RequestAttribute> requestAttributes) {
        return requestAttributes == null ? List.of() : requestAttributes;
    }

    private static List<? extends AttributeContent> contentInV3(RequestAttribute requestAttribute) {
        if (requestAttribute.getVersion() == AttributeVersion.V3) {
            return ((RequestAttributeV3) requestAttribute).getContent();
        }
        return ((RequestAttributeV2) requestAttribute)
                .getContent()
                .stream()
                .map(content -> AttributeVersionHelper
                        .convertAttributeContentToV3(content, requestAttribute.getContentType()))
                .toList();
    }

    /** Empty content still needs validation, because the definition may require a value. */
    private static void addValidated(List<PreparedContent> contents, AttributeDefinition definition,
            List<? extends AttributeContent> contentItems) throws AttributeException {
        List<AttributeContent> converted = contentItems == null ? null : inDefinitionVersion(definition, contentItems);
        AttributeContentValidation.validateAttributeContent(definition, converted);
        if (converted != null && !converted.isEmpty()) {
            contents.add(protect(definition, converted));
        }
    }

    private static PreparedContent protect(AttributeDefinition definition, List<AttributeContent> convertedItems)
            throws AttributeException {
        if (definition.getProtectionLevel() != ProtectionLevel.ENCRYPTED) {
            return plaintextContent(definition, convertedItems);
        }
        List<PreparedValue> values = new ArrayList<>();
        for (AttributeContent item : convertedItems) {
            values.add(new PreparedValue(item, AttributeContentProtection.encryptAttributeContent(definition, item)));
        }
        return new PreparedContent(definition.getUuid(), definition.getName(), formatOf(definition), values);
    }

    /** Prepares unchecked values of a definition that stores plaintext. */
    static PreparedContent convertAndPreparePlaintext(AttributeDefinition definition,
            List<? extends AttributeContent> contentItems) {
        return plaintextContent(definition, inDefinitionVersion(definition, contentItems));
    }

    private static PreparedContent plaintextContent(AttributeDefinition definition,
            List<AttributeContent> convertedItems) {
        List<PreparedValue> values = convertedItems.stream().map(PreparedValue::unencrypted).toList();
        return new PreparedContent(definition.getUuid(), definition.getName(), formatOf(definition), values);
    }

    private static StorageFormat formatOf(AttributeDefinition definition) {
        return StorageFormat.of(definition.getVersion(), definition.getContentType(), definition.getProtectionLevel());
    }

    /** Content sent in an older schema version than its definition's, moved up to the definition's version. */
    private static List<AttributeContent> inDefinitionVersion(AttributeDefinition attributeDefinition,
            List<? extends AttributeContent> contentItems) {
        return contentItems
                .stream()
                .map(item -> AttributeVersionHelper
                        .toVersion(item, attributeDefinition.getVersion(), attributeDefinition.getContentType()))
                .toList();
    }
}
