package com.otilm.core.dao.repository;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.ApprovalProfileRelation;
import com.otilm.core.dao.entity.ApprovalProfileVersion;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

@Repository
public interface ApprovalProfileRelationRepository extends SecurityFilterRepository<ApprovalProfileRelation, UUID> {

    Optional<List<ApprovalProfileRelation>> findByResourceUuid(final UUID resourceUuid);

    @EntityGraph(attributePaths = {"approvalProfile", "approvalProfile.approvalProfileVersions"})
    Optional<List<ApprovalProfileRelation>> findByResourceUuidAndResource(final UUID resourceUuid,
            final Resource resource);

    /** The current version must have a step that actually holds the request for approval. */
    @Query("""
            SELECT version FROM ApprovalProfileRelation relation
            JOIN relation.approvalProfile.approvalProfileVersions version
            WHERE relation.resourceUuid = :resourceUuid AND relation.resource = :resource
                AND version.version = (SELECT MAX(other.version) FROM ApprovalProfileVersion other
                    WHERE other.approvalProfileUuid = relation.approvalProfileUuid)
                AND EXISTS (SELECT step FROM ApprovalStep step
                    WHERE step.approvalProfileVersionUuid = version.uuid AND step.requiredApprovals > 0)
            """)
    Optional<ApprovalProfileVersion> findHoldingApprovalVersion(UUID resourceUuid, Resource resource);

    boolean existsByApprovalProfileUuidAndResourceAndResourceUuid(UUID approvalProfileUuid, Resource resource,
            UUID resourceUuid);

    void deleteByApprovalProfileUuidAndResourceAndResourceUuid(UUID value, Resource resource,
            UUID associationObjectUuid);

    List<ApprovalProfileRelation> findDistinctByResourceAndResourceUuid(Resource resource, UUID associationObjectUuid);

    boolean existsByResourceAndResourceUuid(Resource resource, UUID resourceUuid);

}
