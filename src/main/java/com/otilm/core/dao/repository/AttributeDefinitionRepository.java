package com.otilm.core.dao.repository;

import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.model.AttributeDefinitionIdentity;
import com.otilm.core.model.SearchFieldObject;
import jakarta.persistence.LockModeType;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface AttributeDefinitionRepository extends SecurityFilterRepository<AttributeDefinition, String> {
    Optional<AttributeDefinition> findByUuid(UUID uuid);

    Optional<AttributeDefinition> findByUuidAndType(UUID uuid, AttributeType type);

    Optional<AttributeDefinition> findByUuidAndTypeAndGlobalTrue(UUID uuid, AttributeType type);

    /** The global definition, locked until the transaction ends, for an edit that derives values from it. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT ad FROM AttributeDefinition ad WHERE ad.uuid = :uuid AND ad.type = :type AND ad.global = true")
    Optional<AttributeDefinition> findGlobalForUpdate(@Param("uuid") UUID uuid, @Param("type") AttributeType type);

    Optional<AttributeDefinition> findByAttributeUuid(UUID uuid);

    List<AttributeDefinition> findByAttributeUuidIn(Collection<UUID> attributeUuids);

    List<AttributeDefinition> findByTypeAndConnectorUuidAndAttributeUuidInAndNameIn(AttributeType type,
            UUID connectorUuid, List<UUID> uuids, List<String> names);

    List<AttributeDefinition> findAllByTypeAndConnectorUuidAndName(AttributeType type, UUID connectorUuid,
            String attributeName);

    List<AttributeDefinition> findByTypeAndGlobal(AttributeType type, boolean global);

    List<AttributeDefinition> findByConnectorUuidAndTypeAndGlobal(UUID connectorUuid, AttributeType type,
            boolean global);

    Optional<AttributeDefinition> findByTypeAndNameAndGlobal(AttributeType attributeType, String attributeName,
            boolean global);

    Optional<AttributeDefinition> findByConnectorUuidAndAttributeUuid(UUID connectorUuid, UUID attributeUuid);

    Optional<AttributeDefinition> findByTypeAndConnectorUuidAndName(AttributeType type, UUID connectorUuid,
            String attributeName);

    Optional<AttributeDefinition> findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType attributeType,
            UUID connectorUuid, UUID attributeUuid, String attributeName);

    Optional<AttributeDefinition> findByTypeAndName(AttributeType type, String attributeName);

    Boolean existsByTypeAndName(AttributeType type, String attributeName);

    /**
     * The definitions of these types and names that belong to the resource's catalogue: related to the resource, or
     * holding content on one of its objects, the same membership the searchable-fields queries below apply. Each half
     * probes per definition: uncorrelated IN subqueries over the two tables would make the planner read every content
     * mapping of the resource.
     */
    @Query("""
            SELECT new com.otilm.core.model.AttributeDefinitionIdentity(ad.uuid, ad.type, ad.name, ad.contentType)
                FROM AttributeDefinition ad
                WHERE ad.type IN ?2 AND ad.name IN ?3 AND EXISTS (
                    SELECT 1 FROM AttributeRelation ar
                        WHERE ar.attributeDefinitionUuid = ad.uuid AND ar.resource = ?1
                )
            UNION
            SELECT new com.otilm.core.model.AttributeDefinitionIdentity(ad.uuid, ad.type, ad.name, ad.contentType)
                FROM AttributeDefinition ad
                WHERE ad.type IN ?2 AND ad.name IN ?3 AND EXISTS (
                    SELECT 1 FROM AttributeContentItem aci
                        WHERE aci.attributeDefinitionUuid = ad.uuid AND EXISTS (
                            SELECT 1 FROM AttributeContent2Object aco
                                WHERE aco.attributeContentItemUuid = aci.uuid AND aco.objectType = ?1
                        )
                )
            """)
    List<AttributeDefinitionIdentity> findIdentitiesOfResource(Resource resource, Collection<AttributeType> types,
            Collection<String> names);

    Boolean existsByTypeAndNameAndGlobalTrue(AttributeType type, String attributeName);

    @Modifying
    @Query("UPDATE AttributeDefinition ad SET ad.connectorUuid = NULL WHERE ad.type = ?1 AND ad.connectorUuid = ?2")
    void removeConnectorByTypeAndConnectorUuid(AttributeType attributeType, UUID connectorUuid);

    @Modifying(flushAutomatically = true)
    @Query("""
            UPDATE AttributeDefinition ad
            SET ad.operation = ?2, ad.updatedAt = CURRENT_TIMESTAMP
            WHERE ad.uuid = ?1 AND ad.operation IS NULL
            """)
    int claimOperation(UUID definitionUuid, String operation);

    Long deleteByTypeAndConnectorUuid(AttributeType attributeType, UUID connectorUuid);

    /*
     * The following SELECT has been carefully optimized for PostgreSQL's query planner, together with relevant database
     * indices. The original LEFT JOIN over 4 tables is split into two SELECTS, using a sub-SELECT to optimize further.
     */
    @Query("""
            SELECT DISTINCT new com.otilm.core.model.SearchFieldObject(
                ad.uuid, ad.name, ad.contentType, ad.type, ad.label, ad.visible, ad.definition)
                FROM AttributeDefinition ad
                LEFT JOIN AttributeRelation ar ON ar.attributeDefinitionUuid = ad.uuid
                WHERE ad.type IN ?2 AND ar.resource = ?1
            UNION
            SELECT DISTINCT new com.otilm.core.model.SearchFieldObject(
                ad.uuid, ad.name, ad.contentType, ad.type, ad.label, ad.visible, ad.definition)
                FROM AttributeDefinition ad
                WHERE ad.type IN ?2 AND ad.uuid IN (
                    SELECT aci.attributeDefinitionUuid
                        FROM AttributeContentItem aci
                        WHERE aci.uuid IN (
                            SELECT aco.attributeContentItemUuid
                                FROM AttributeContent2Object aco
                                WHERE aco.objectType = ?1
                        )
                )
            """)
    List<SearchFieldObject> findDistinctAttributeSearchFieldsByResourceAndAttrType(final Resource resourceType,
            final List<AttributeType> attributeTypes);

    /*
     * The following SELECT has been carefully optimized for PostgreSQL's query planner, together with relevant database
     * indices. The original LEFT JOIN over 4 tables is split into two SELECTS, using a sub-SELECT to optimize further.
     */
    @Query("""
            SELECT DISTINCT new com.otilm.core.model.SearchFieldObject(
                ad.uuid, ad.name, ad.contentType, ad.type, ad.label, ad.visible, ad.definition)
                FROM AttributeDefinition ad
                LEFT JOIN AttributeRelation ar ON ar.attributeDefinitionUuid = ad.uuid
                WHERE ad.type IN ?2 AND ar.resource = ?1 AND ad.contentType IN ?3
            UNION
            SELECT DISTINCT new com.otilm.core.model.SearchFieldObject(
                ad.uuid, ad.name, ad.contentType, ad.type, ad.label, ad.visible, ad.definition)
                FROM AttributeDefinition ad
                WHERE ad.type IN ?2 AND ad.contentType IN ?3 AND ad.uuid IN (
                    SELECT aci.attributeDefinitionUuid
                        FROM AttributeContentItem aci
                        WHERE aci.uuid IN (
                            SELECT aco.attributeContentItemUuid
                                FROM AttributeContent2Object aco
                                WHERE aco.objectType = ?1
                        )
                )
            """)
    List<SearchFieldObject> findDistinctAttributeSearchFieldsByResourceAndAttrTypeAndAttrContentType(
            final Resource resourceType, final List<AttributeType> attributeTypes,
            final List<AttributeContentType> attributeContentTypes);
}
