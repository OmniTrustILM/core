package com.otilm.core.dao.repository;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.GroupAssociation;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface GroupAssociationRepository extends JpaRepository<GroupAssociation, UUID> {
    List<GroupAssociation> findByResourceAndObjectUuid(Resource resource, UUID objectUuid);

    @EntityGraph(attributePaths = "group")
    List<GroupAssociation> findWithAssociationsByResourceAndObjectUuidIn(Resource resource, List<UUID> objectUuids);

    boolean existsByResourceAndObjectUuidAndGroupUuid(Resource resource, UUID objectUuid, UUID groupUuid);

    Long deleteByGroupUuid(UUID groupUuid);

    Long deleteByResourceAndObjectUuid(Resource resource, UUID objectUuid);

    @Modifying
    @Query("DELETE FROM GroupAssociation a WHERE a.resource = :resource AND a.objectUuid IN :objectUuids")
    int deleteByResourceAndObjectUuidIn(@Param("resource") Resource resource,
            @Param("objectUuids") List<UUID> objectUuids);

    Long deleteByResourceAndObjectUuidAndGroupUuid(Resource resource, UUID objectUuid, UUID groupUuid);

}
