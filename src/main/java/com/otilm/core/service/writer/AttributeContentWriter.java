package com.otilm.core.service.writer;

import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.service.store.AttributeContentScope;
import com.otilm.core.service.store.AttributeContentStore;
import com.otilm.core.service.store.AttributeWriteSet;
import com.otilm.core.service.store.AttributeWriteSet.PreparedContent;
import java.util.List;
import java.util.UUID;

/** Runs each {@link AttributeContentStore} operation in the caller's transaction, or else in one of its own. */
@Writer
public class AttributeContentWriter {

    private final AttributeContentStore contentStore;

    public AttributeContentWriter(AttributeContentStore contentStore) {
        this.contentStore = contentStore;
    }

    public void persist(ObjectAttributeContentInfo target, @Sensitive AttributeWriteSet writeSet) {
        contentStore.persist(target, writeSet);
    }

    public void storePlaintextWithoutObject(@Sensitive PreparedContent content) {
        contentStore.storePlaintextWithoutObject(content);
    }

    public long delete(ObjectAttributeContentInfo target, AttributeContentScope scope) {
        return contentStore.delete(target, scope);
    }

    public int deleteMappingsOfObjects(Resource objectType, List<UUID> objectUuids) {
        return contentStore.deleteMappingsOfObjects(objectType, objectUuids);
    }

    public long deleteMappingsOfSource(AttributeType attributeType, UUID connectorUuid, Resource objectType,
            Resource sourceObjectType, UUID sourceObjectUuid) {
        return contentStore
                .deleteMappingsOfSource(attributeType, connectorUuid, objectType, sourceObjectType, sourceObjectUuid);
    }

    public long deleteValuesAndMappingsOfDefinition(UUID definitionUuid) {
        return contentStore.deleteValuesAndMappingsOfDefinition(definitionUuid);
    }

    public void copy(Resource objectType, UUID fromObjectUuid, UUID toObjectUuid) {
        contentStore.copy(objectType, fromObjectUuid, toObjectUuid);
    }

    public void copyOfType(AttributeType attributeType, Resource objectType, UUID fromObjectUuid, UUID toObjectUuid) {
        contentStore.copyOfType(attributeType, objectType, fromObjectUuid, toObjectUuid);
    }
}
