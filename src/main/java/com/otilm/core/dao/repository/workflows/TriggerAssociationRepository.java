package com.otilm.core.dao.repository.workflows;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.entity.workflows.TriggerAssociation;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface TriggerAssociationRepository extends SecurityFilterRepository<TriggerAssociation, UUID> {

    List<TriggerAssociation> findByTriggerUuid(UUID triggerUuid);

    List<TriggerAssociation> findAllByResourceAndObjectUuidOrderByTriggerOrderAsc(Resource resource, UUID objectUuid);

    @EntityGraph(attributePaths = {
            "trigger",
            "trigger.rules",
            "trigger.rules.conditions",
            "trigger.rules.conditions.items",
            "trigger.actions",
            "trigger.actions.executions",
            "trigger.actions.executions.items"})
    List<TriggerAssociation> findAllByEventAndResourceAndObjectUuidOrderByTriggerOrderAsc(ResourceEvent resourceEvent,
            Resource resource, UUID objectUuid);

    void deleteByTriggerUuid(UUID triggerUuid);

    Long deleteByResourceAndObjectUuid(Resource resource, UUID objectUuid);

    @Modifying
    @Query("DELETE FROM TriggerAssociation a WHERE a.resource = :resource AND a.objectUuid IN :objectUuids")
    int deleteByResourceAndObjectUuidIn(@Param("resource") Resource resource,
            @Param("objectUuids") List<UUID> objectUuids);

    void deleteByEventAndResourceAndObjectUuid(ResourceEvent event, Resource resource, UUID objectUuid);

}
