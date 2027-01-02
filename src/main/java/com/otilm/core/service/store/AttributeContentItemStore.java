package com.otilm.core.service.store;

import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.serialization.AttributeContentJson;
import jakarta.persistence.EntityManager;
import java.util.UUID;
import org.hibernate.query.NativeQuery;

/** The plaintext rows of a definition, each shared by every object holding its value. */
@Store
public class AttributeContentItemStore {

    private static final String INSERT_IF_ABSENT = """
            INSERT INTO {h-schema}attribute_content_item (uuid, attribute_definition_uuid, json)
            VALUES (:uuid, :definitionUuid, CAST(:json AS jsonb))
            ON CONFLICT (attribute_definition_uuid, json_digest) DO NOTHING
            """;

    private static final String FIND_PLAINTEXT = "SELECT * FROM {h-schema}attribute_content_item"
            + " WHERE attribute_definition_uuid = :definitionUuid AND json_digest = "
            + AttributeContentItem.DIGEST_OF_JSON_PARAMETER;

    private final EntityManager entityManager;

    public AttributeContentItemStore(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    /**
     * Stores a plaintext value for the definition unless it is already there. A concurrent writer of the same value
     * makes this wait for its transaction: when it commits, this writes nothing; when it rolls back, this stores the
     * value.
     *
     * <p>
     * The statement declares the tables it depends on, so Hibernate flushes before it only when a content item or a
     * definition is pending — a definition created earlier in the transaction has to land before a row referencing it —
     * and not for every write the caller has queued, as a native statement without declared tables would.
     *
     * @return whether this call stored the value
     */
    public boolean insertIfAbsent(UUID definitionUuid, @Sensitive AttributeContent content) {
        NativeQuery<?> insert = entityManager.createNativeQuery(INSERT_IF_ABSENT).unwrap(NativeQuery.class);
        return insert
                .addSynchronizedEntityClass(AttributeContentItem.class)
                .addSynchronizedEntityClass(AttributeDefinition.class)
                .setParameter("uuid", UUID.randomUUID())
                .setParameter("definitionUuid", definitionUuid)
                .setParameter("json", AttributeContentJson.render(content))
                .executeUpdate() == 1;
    }

    /**
     * The definition's plaintext row holding a value, found through {@code uq_attribute_content_item_value}'s key,
     * which an encrypted row does not carry.
     */
    public AttributeContentItem findPlaintext(UUID definitionUuid, @Sensitive AttributeContent content) {
        NativeQuery<?> query = entityManager
                .createNativeQuery(FIND_PLAINTEXT, AttributeContentItem.class)
                .unwrap(NativeQuery.class);
        return (AttributeContentItem) query
                .addSynchronizedEntityClass(AttributeContentItem.class)
                .setParameter("definitionUuid", definitionUuid)
                .setParameter("json", AttributeContentJson.render(content))
                .uniqueResult();
    }
}
