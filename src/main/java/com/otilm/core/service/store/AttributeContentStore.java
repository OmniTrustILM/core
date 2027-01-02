package com.otilm.core.service.store;

import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.attribute.engine.AttributeContentProtection;
import com.otilm.core.attribute.engine.AttributeVersionHelper;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.serialization.AttributeContentJson;
import com.otilm.core.service.store.AttributeWriteSet.PreparedContent;
import com.otilm.core.service.store.AttributeWriteSet.PreparedValue;
import com.otilm.core.service.store.AttributeWriteSet.StorageFormat;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Tuple;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;
import org.hibernate.query.NativeQuery;
import org.hibernate.type.StandardBasicTypes;
import org.springframework.dao.OptimisticLockingFailureException;

/** Stores, copies and deletes the attribute content of objects. */
@Store
public class AttributeContentStore {

    /**
     * Rows are locked in the order definitions are registered in. A share lock lets content writes of one definition
     * run side by side, and makes a change of the definition wait for them.
     */
    private static final String LOCK_DEFINITIONS = """
            SELECT uuid, version, content_type, protection_level FROM {h-schema}attribute_definition
            WHERE uuid IN (:uuids) ORDER BY attribute_uuid, name COLLATE "C" FOR SHARE
            """;

    private final EntityManager entityManager;
    private final AttributeContentItemStore contentItemStore;
    private final AttributeContentItemRepository contentItemRepository;
    private final AttributeContent2ObjectRepository contentMappingRepository;

    public AttributeContentStore(EntityManager entityManager, AttributeContentItemStore contentItemStore,
            AttributeContentItemRepository contentItemRepository,
            AttributeContent2ObjectRepository contentMappingRepository) {
        this.entityManager = entityManager;
        this.contentItemStore = contentItemStore;
        this.contentItemRepository = contentItemRepository;
        this.contentMappingRepository = contentMappingRepository;
    }

    /**
     * Replaces the content the set names with the set's values.
     *
     * @throws OptimisticLockingFailureException when the definition of one of the values was deleted or changed its
     * storage format after the set was prepared; the object keeps its stored content then
     */
    public void persist(ObjectAttributeContentInfo target, @Sensitive AttributeWriteSet writeSet) {
        lockAndRequireExpectedFormats(writeSet.contents());
        delete(target, writeSet.replaced());
        writeSet
                .contents()
                .stream()
                .sorted(Comparator.comparing(PreparedContent::definitionUuid))
                .forEach(content -> store(target, content));
    }

    /**
     * Stores the plaintext values the definition does not hold yet, without giving them to an object. A definition that
     * is encrypted, was deleted, or changed its storage format after the content was prepared is skipped: the write
     * that gives an object one of the values stores it then.
     */
    public void storePlaintextWithoutObject(@Sensitive PreparedContent content) {
        Map<UUID, StorageFormat> locked = lockFormats(List.of(content));
        if (content.expectedFormat().encrypted() || !hasExpectedFormat(content, locked)) {
            return;
        }
        content
                .values()
                .stream()
                .map(PreparedValue::plaintext)
                .sorted(Comparator.comparing(AttributeContentJson::canonical))
                .forEach(value -> contentItemStore.insertIfAbsent(content.definitionUuid(), value));
    }

    /** Deletes the object's mappings to values in the scope, and returns their number. */
    public long delete(ObjectAttributeContentInfo target, AttributeContentScope scope) {
        Resource objectType = target.objectType();
        UUID objectUuid = target.objectUuid();
        return switch (scope) {
            case AttributeContentScope.Nothing() -> 0;
            case AttributeContentScope.Everything() ->
                contentMappingRepository.deleteByObjectTypeAndObjectUuid(objectType, objectUuid);
            case AttributeContentScope.OfVersion(int objectVersion) -> contentMappingRepository
                    .deleteByObjectTypeAndObjectUuidAndObjectVersion(objectType, objectUuid, objectVersion);
            case AttributeContentScope.OfType(AttributeType type) -> contentMappingRepository
                    .deleteByAttributeContentItemAttributeDefinitionTypeAndObjectTypeAndObjectUuid(type, objectType,
                            objectUuid);
            case AttributeContentScope.OfSource(AttributeType type) -> contentMappingRepository
                    .deleteByAttributeContentItemAttributeDefinitionTypeAndConnectorUuidAndObjectTypeAndObjectUuidAndSourceObjectTypeAndSourceObjectUuid(
                            type, target.connectorUuid(), objectType, objectUuid, target.sourceObjectType(),
                            target.sourceObjectUuid());
            case AttributeContentScope.OfOperation(AttributeType type) -> deleteMappingsOfOperation(target, type);
            case AttributeContentScope.OfOperationOfAnySource(AttributeType type) -> contentMappingRepository
                    .deleteAllOperationAttributesByVersion(type,
                            Objects.requireNonNull(target.operation(), "operation"), target.purpose(), objectType,
                            objectUuid, Objects.requireNonNull(target.objectVersion(), "objectVersion"));
            case AttributeContentScope.OfDefinition(UUID definitionUuid) ->
                deleteMappingsToDefinition(target, definitionUuid);
            case AttributeContentScope.OfDefinitionsAcrossAllVersions(AttributeType type, List<UUID> definitionUuids) ->
                contentMappingRepository
                        .deleteByAttributeContentItemAttributeDefinitionTypeAndAttributeContentItemAttributeDefinitionUuidInAndObjectTypeAndObjectUuid(
                                type, definitionUuids, objectType, objectUuid);
            case AttributeContentScope.OfOtherDefinitionsAcrossAllVersions(AttributeType type, List<UUID> keptDefinitionUuids) ->
                contentMappingRepository
                        .deleteByAttributeContentItemAttributeDefinitionTypeAndAttributeContentItemAttributeDefinitionUuidNotInAndObjectTypeAndObjectUuid(
                                type, keptDefinitionUuids, objectType, objectUuid);
        };
    }

    /** Deletes the objects' mappings to values, and returns their number. */
    public int deleteMappingsOfObjects(Resource objectType, List<UUID> objectUuids) {
        return contentMappingRepository.deleteByObjectTypeAndObjectUuidIn(objectType, objectUuids);
    }

    /** Deletes the mappings that all objects of a type got from one source object, and returns their number. */
    public long deleteMappingsOfSource(AttributeType attributeType, UUID connectorUuid, Resource objectType,
            Resource sourceObjectType, UUID sourceObjectUuid) {
        return contentMappingRepository
                .deleteByAttributeContentItemAttributeDefinitionTypeAndConnectorUuidAndObjectTypeAndSourceObjectTypeAndSourceObjectUuid(
                        attributeType, connectorUuid, objectType, sourceObjectType, sourceObjectUuid);
    }

    /** Deletes a definition's values and every mapping to them, and returns the number of mappings. */
    public long deleteValuesAndMappingsOfDefinition(UUID definitionUuid) {
        long deleted = contentMappingRepository.deleteByAttributeContentItemAttributeDefinitionUuid(definitionUuid);
        contentItemRepository.deleteByAttributeDefinitionUuid(definitionUuid);
        return deleted;
    }

    /**
     * Deletes the connector's data attribute content. Metadata it reported stays, without naming the connector. The
     * data content is deleted first, because the last step clears the connector it is found by.
     */
    public void removeConnector(UUID connectorUuid) {
        contentMappingRepository
                .deleteByAttributeContentItemAttributeDefinitionTypeAndConnectorUuid(AttributeType.DATA, connectorUuid);
        contentItemRepository
                .deleteByAttributeDefinitionTypeAndAttributeDefinitionConnectorUuid(AttributeType.DATA, connectorUuid);
        contentMappingRepository.removeConnectorByConnectorUuid(connectorUuid);
    }

    /** Gives the target every value the source holds. */
    public void copy(Resource objectType, UUID fromObjectUuid, UUID toObjectUuid) {
        copyMappings(contentMappingRepository.findByObjectTypeAndObjectUuid(objectType, fromObjectUuid), toObjectUuid);
    }

    /** Gives the target every value of one attribute type the source holds. */
    public void copyOfType(AttributeType attributeType, Resource objectType, UUID fromObjectUuid, UUID toObjectUuid) {
        copyMappings(contentMappingRepository
                .findByObjectTypeAndObjectUuidAndAttributeContentItemAttributeDefinitionType(objectType, fromObjectUuid,
                        attributeType),
                toObjectUuid);
    }

    private void lockAndRequireExpectedFormats(List<PreparedContent> contents) {
        Map<UUID, StorageFormat> current = lockFormats(contents);
        for (PreparedContent content : contents) {
            if (!hasExpectedFormat(content, current)) {
                throw new OptimisticLockingFailureException(
                        "The definition of attribute %s (%s) was deleted or changed its storage format after its content was prepared"
                                .formatted(content.attributeName(), content.definitionUuid()));
            }
        }
    }

    private static boolean hasExpectedFormat(PreparedContent content, Map<UUID, StorageFormat> current) {
        return content.expectedFormat().equals(current.get(content.definitionUuid()));
    }

    /**
     * Returns the format of each definition that still exists. The lock keeps the definitions unchanged until the
     * transaction ends.
     */
    private Map<UUID, StorageFormat> lockFormats(List<PreparedContent> contents) {
        if (contents.isEmpty()) {
            return Map.of();
        }
        // With its table declared, this statement triggers a flush only when a definition is pending.
        NativeQuery<Tuple> query = entityManager
                .createNativeQuery(LOCK_DEFINITIONS, Tuple.class)
                .unwrap(NativeQuery.class);
        return query
                .addSynchronizedEntityClass(AttributeDefinition.class)
                .addScalar("uuid", StandardBasicTypes.UUID)
                .addScalar("version", StandardBasicTypes.INTEGER)
                .addScalar("content_type", StandardBasicTypes.STRING)
                .addScalar("protection_level", StandardBasicTypes.STRING)
                .setParameterList("uuids", contents.stream().map(PreparedContent::definitionUuid).distinct().toList())
                .getResultList()
                .stream()
                .collect(Collectors.toMap(row -> row.get("uuid", UUID.class), AttributeContentStore::formatOf));
    }

    private static StorageFormat formatOf(Tuple definition) {
        String contentType = definition.get("content_type", String.class);
        String protectionLevel = definition.get("protection_level", String.class);
        return StorageFormat
                .of(definition.get("version", Integer.class),
                        contentType == null ? null : AttributeContentType.valueOf(contentType),
                        protectionLevel == null ? null : ProtectionLevel.valueOf(protectionLevel));
    }

    private void store(ObjectAttributeContentInfo target, PreparedContent content) {
        if (content.expectedFormat().encrypted()) {
            storeEncrypted(target, content);
        } else {
            storePlaintext(target, content);
        }
    }

    private void storePlaintext(ObjectAttributeContentInfo target, PreparedContent content) {
        Map<String, AttributeContentItem> rows = findOrCreateContentItems(content);
        for (int order = 0; order < content.values().size(); order++) {
            AttributeContent value = content.values().get(order).plaintext();
            mapUnlessMapped(target, rows.get(AttributeContentJson.canonical(value)), order);
        }
    }

    /**
     * Ciphertexts of equal values differ, so a value the object already holds is found by its plaintext.
     */
    private void storeEncrypted(ObjectAttributeContentInfo target, PreparedContent content) {
        List<DecryptedItem> held = decryptedItemsOf(target, content);
        for (int order = 0; order < content.values().size(); order++) {
            PreparedValue value = content.values().get(order);
            AttributeContentItem equalItem = findEqual(held, value.plaintext());
            if (equalItem != null) {
                mapUnlessMapped(target, equalItem, order);
                continue;
            }
            AttributeContentItem created = createEncryptedItem(content, value);
            // an equal value later in the same content reuses this row
            held.add(new DecryptedItem(created, value.plaintext()));
            map(target, created, order);
        }
    }

    private AttributeContentItem createEncryptedItem(PreparedContent content, PreparedValue value) {
        AttributeContentItem item = new AttributeContentItem();
        item.setAttributeDefinitionUuid(content.definitionUuid());
        item
                .setJson(AttributeVersionHelper
                        .createEncryptedContent(value.plaintext().getReference(),
                                content.expectedFormat().contentType(), content.expectedFormat().schemaVersion()));
        item.setEncryptedData(value.ciphertext());
        return contentItemRepository.save(item);
    }

    /**
     * The definition's row for each plaintext value, keyed by the value's {@link AttributeContentJson#canonical
     * canonical} rendering. A plaintext value has one row per definition, shared by every object holding it. New values
     * are stored in the order {@link #storePlaintextWithoutObject} uses, so two writes storing the same new values wait
     * on each other in that order instead of each holding one value the other needs.
     */
    private Map<String, AttributeContentItem> findOrCreateContentItems(PreparedContent content) {
        Map<String, AttributeContent> byRendering = new TreeMap<>();
        content
                .values()
                .forEach(value -> byRendering
                        .putIfAbsent(AttributeContentJson.canonical(value.plaintext()), value.plaintext()));
        Map<String, AttributeContentItem> rows = new HashMap<>();
        byRendering
                .forEach((rendering, value) -> rows
                        .put(rendering, findOrCreateContentItem(content.definitionUuid(), value)));
        return rows;
    }

    /**
     * The definition's row for a plaintext value, stored first when the definition does not hold it yet. Writers racing
     * to store the same new value converge on one row: the insert yields to {@code uq_attribute_content_item_value}
     * instead of failing, and the row is read back.
     */
    private AttributeContentItem findOrCreateContentItem(UUID definitionUuid, AttributeContent content) {
        AttributeContentItem existing = contentItemStore.findPlaintext(definitionUuid, content);
        if (existing != null) {
            return existing;
        }
        contentItemStore.insertIfAbsent(definitionUuid, content);
        AttributeContentItem stored = contentItemStore.findPlaintext(definitionUuid, content);
        if (stored == null) {
            throw new IllegalStateException(
                    "An attribute value of definition %s was stored but cannot be read back".formatted(definitionUuid));
        }
        return stored;
    }

    /**
     * The definition's encrypted values the object holds, so the number of decryptions follows the object's content.
     */
    private List<DecryptedItem> decryptedItemsOf(ObjectAttributeContentInfo target, PreparedContent content) {
        List<DecryptedItem> decrypted = new ArrayList<>();
        for (AttributeContentItem item : contentMappingRepository
                .findMappedContentItems(content.definitionUuid(), target.objectType(), target.objectUuid())) {
            if (item.getEncryptedData() == null) {
                continue;
            }
            AttributeContent plaintext = AttributeContentProtection
                    .decryptedContentItem(item.getJson(), content.expectedFormat().schemaVersion(),
                            content.expectedFormat().contentType(), item.getEncryptedData(), AttributeContentProtection
                                    .contentContext(content.attributeName(), target.objectType(), target.objectUuid()));
            decrypted.add(new DecryptedItem(item, plaintext));
        }
        return decrypted;
    }

    private static AttributeContentItem findEqual(Collection<DecryptedItem> items, AttributeContent plaintext) {
        return items
                .stream()
                .filter(item -> AttributeContentProtection.attributeContentEquals(item.plaintext(), plaintext))
                .map(DecryptedItem::item)
                .findFirst()
                .orElse(null);
    }

    // TODO: do we need to allow duplicate content items for one attribute definition? Maybe if attribute is
    // list or do this check just for META attributes?
    private void mapUnlessMapped(ObjectAttributeContentInfo target, AttributeContentItem item, int order) {
        boolean mapped = !contentMappingRepository
                .findExistingContentMapping(target.connectorUuid(), item.getUuid(), target.objectType(),
                        target.objectUuid(), target.objectVersion(), target.sourceObjectType(),
                        target.sourceObjectUuid(), target.purpose())
                .isEmpty();
        if (!mapped) {
            map(target, item, order);
        }
    }

    private void map(ObjectAttributeContentInfo target, AttributeContentItem item, int order) {
        AttributeContent2Object mapping = new AttributeContent2Object();
        mapping.setObjectUuid(target.objectUuid());
        mapping.setObjectType(target.objectType());
        mapping.setConnectorUuid(target.connectorUuid());
        mapping.setSourceObjectUuid(target.sourceObjectUuid());
        mapping.setSourceObjectType(target.sourceObjectType());
        mapping.setSourceObjectName(target.sourceObjectName());
        mapping.setPurpose(target.purpose());
        mapping.setObjectVersion(target.objectVersion());
        mapping.setOrder(order);
        mapping.setAttributeContentItem(item);
        contentMappingRepository.save(mapping);
    }

    private long deleteMappingsOfOperation(ObjectAttributeContentInfo target, AttributeType type) {
        if (target.objectVersion() != null) {
            return contentMappingRepository
                    .deleteOperationObjectAttributesByVersion(type, target.operation(), target.purpose(),
                            target.connectorUuid(), target.objectType(), target.objectUuid(), target.objectVersion(),
                            target.sourceObjectType(), target.sourceObjectUuid());
        }
        return contentMappingRepository
                .deleteOperationObjectAttributesUnversioned(type, target.operation(), target.purpose(),
                        target.connectorUuid(), target.objectType(), target.objectUuid(), target.sourceObjectType(),
                        target.sourceObjectUuid());
    }

    private long deleteMappingsToDefinition(ObjectAttributeContentInfo target, UUID definitionUuid) {
        if (target.objectVersion() != null) {
            return contentMappingRepository
                    .deleteByObjectTypeAndObjectUuidAndObjectVersionAndAttributeContentItemAttributeDefinitionUuid(
                            target.objectType(), target.objectUuid(), target.objectVersion(), definitionUuid);
        }
        return contentMappingRepository
                .deleteByObjectTypeAndObjectUuidAndAttributeContentItemAttributeDefinitionUuid(target.objectType(),
                        target.objectUuid(), definitionUuid);
    }

    private void copyMappings(List<AttributeContent2Object> mappings, UUID targetObjectUuid) {
        List<AttributeContent2Object> copies = mappings
                .stream()
                .map(mapping -> copyMapping(mapping, targetObjectUuid))
                .toList();
        contentMappingRepository.saveAll(copies);
    }

    private static AttributeContent2Object copyMapping(AttributeContent2Object mapping, UUID objectUuid) {
        AttributeContent2Object copy = new AttributeContent2Object();
        copy.setConnectorUuid(mapping.getConnectorUuid());
        copy.setAttributeContentItemUuid(mapping.getAttributeContentItemUuid());
        copy.setObjectType(mapping.getObjectType());
        copy.setObjectUuid(objectUuid);
        copy.setSourceObjectType(mapping.getSourceObjectType());
        copy.setSourceObjectUuid(mapping.getSourceObjectUuid());
        copy.setSourceObjectName(mapping.getSourceObjectName());
        copy.setOrder(mapping.getOrder());
        copy.setPurpose(mapping.getPurpose());
        copy.setObjectVersion(mapping.getObjectVersion());
        return copy;
    }

    private record DecryptedItem(AttributeContentItem item, AttributeContent plaintext) {
    }
}
