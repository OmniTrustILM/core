package com.otilm.core.dao.repository;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface ComplianceProfileAssociationRepository
        extends
            SecurityFilterRepository<ComplianceProfileAssociation, UUID> {

    List<ComplianceProfileAssociation> findByComplianceProfileUuidAndResource(UUID complianceProfileUuid,
            Resource resource);

    @EntityGraph(attributePaths = {"complianceProfile"})
    List<ComplianceProfileAssociation> findDistinctByResourceAndObjectUuid(Resource resource,
            UUID associationObjectUuid);

    Long countByResourceAndObjectUuid(Resource resource, UUID associationObjectUuid);

    boolean existsByResourceAndObjectUuidIn(Resource resource, List<UUID> associationObjectUuids);

    boolean existsByComplianceProfileUuidAndResourceAndObjectUuid(UUID complianceProfileUuid, Resource resource,
            UUID associationObjectUuid);

    @Query("SELECT DISTINCT a.objectUuid FROM ComplianceProfileAssociation a"
            + " WHERE a.resource = :resource AND a.objectUuid IN :objectUuids")
    Set<UUID> findAssociatedObjectUuids(@Param("resource") Resource resource,
            @Param("objectUuids") Collection<UUID> objectUuids);

    /** A possible source of a failure stored before checks recorded the owning profile. */
    interface AssignedRule {
        UUID getSubjectUuid();

        ComplianceProfileRule getRule();
    }

    @Query("""
            SELECT c.uuid AS subjectUuid, r AS rule FROM Certificate c
            JOIN ComplianceProfileAssociation a ON (a.resource = CERTIFICATE AND a.objectUuid = c.uuid)
                OR (a.resource = RA_PROFILE AND a.objectUuid = c.raProfileUuid)
            JOIN a.complianceProfile.complianceRules r
            WHERE c.uuid IN :uuids AND r.resource = CERTIFICATE
            """)
    List<AssignedRule> findCertificateRules(@Param("uuids") Collection<UUID> uuids);

    @Query("""
            SELECT req.uuid AS subjectUuid, r AS rule FROM CertificateRequestEntity req
            LEFT JOIN Certificate c ON c.certificateRequestUuid = req.uuid
            JOIN ComplianceProfileAssociation a ON (a.resource = CERTIFICATE_REQUEST AND a.objectUuid = req.uuid)
                OR (a.resource = RA_PROFILE AND a.objectUuid = c.raProfileUuid)
            JOIN a.complianceProfile.complianceRules r
            WHERE req.uuid IN :uuids AND r.resource = CERTIFICATE_REQUEST
            """)
    List<AssignedRule> findRequestRules(@Param("uuids") Collection<UUID> uuids);

    @Query("""
            SELECT i.uuid AS subjectUuid, r AS rule FROM CryptographicKeyItem i
            JOIN i.key k
            JOIN ComplianceProfileAssociation a ON (a.resource = CRYPTOGRAPHIC_KEY_ITEM AND a.objectUuid = i.uuid)
                OR (a.resource = CRYPTOGRAPHIC_KEY AND a.objectUuid = k.uuid)
                OR (a.resource = TOKEN_PROFILE AND a.objectUuid = k.tokenProfileUuid)
            JOIN a.complianceProfile.complianceRules r
            WHERE i.uuid IN :uuids AND r.resource = CRYPTOGRAPHIC_KEY
            """)
    List<AssignedRule> findKeyItemRules(@Param("uuids") Collection<UUID> uuids);

    @Query("""
            SELECT s.uuid AS subjectUuid, r AS rule FROM Secret s
            JOIN ComplianceProfileAssociation a ON (a.resource = SECRET AND a.objectUuid = s.uuid)
                OR (a.resource = VAULT_PROFILE AND a.objectUuid = s.sourceVaultProfileUuid)
            JOIN a.complianceProfile.complianceRules r
            WHERE s.uuid IN :uuids AND r.resource = SECRET
            """)
    List<AssignedRule> findSecretRules(@Param("uuids") Collection<UUID> uuids);

    /**
     * The deletes below are bulk statements: an object delete removes associations concurrently with them, and a row
     * another transaction already removed must not fail the delete.
     */
    @Modifying
    @Query("DELETE FROM ComplianceProfileAssociation a WHERE a.complianceProfileUuid = :complianceProfileUuid")
    int deleteByComplianceProfileUuid(@Param("complianceProfileUuid") UUID complianceProfileUuid);

    @Modifying
    @Query("DELETE FROM ComplianceProfileAssociation a WHERE a.complianceProfileUuid = :complianceProfileUuid"
            + " AND a.resource = :resource AND a.objectUuid = :objectUuid")
    int deleteByComplianceProfileUuidAndResourceAndObjectUuid(
            @Param("complianceProfileUuid") UUID complianceProfileUuid, @Param("resource") Resource resource,
            @Param("objectUuid") UUID objectUuid);

    @Modifying
    @Query("DELETE FROM ComplianceProfileAssociation a WHERE a.resource = :resource AND a.objectUuid = :objectUuid")
    int deleteByResourceAndObjectUuid(@Param("resource") Resource resource, @Param("objectUuid") UUID objectUuid);

    @Modifying
    @Query("DELETE FROM ComplianceProfileAssociation a WHERE a.resource = :resource AND a.objectUuid IN :objectUuids")
    int deleteByResourceAndObjectUuidIn(@Param("resource") Resource resource,
            @Param("objectUuids") Collection<UUID> objectUuids);

}
