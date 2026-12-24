package com.otilm.core.service.store;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.GroupAssociationRepository;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.dao.repository.notifications.PendingNotificationRepository;
import com.otilm.core.dao.repository.workflows.TriggerAssociationRepository;
import java.util.List;
import java.util.UUID;

/** Removes the rows that name a deleted object through a polymorphic key, which no foreign key cascades from. */
@Store
public class ObjectDependentsStore {

    private final AdvisoryLocks advisoryLocks;
    private final OwnerAssociationRepository ownerAssociationRepository;
    private final GroupAssociationRepository groupAssociationRepository;
    private final CommentRepository commentRepository;
    private final ComplianceProfileAssociationRepository complianceProfileAssociationRepository;
    private final PendingNotificationRepository pendingNotificationRepository;
    private final AttributeContent2ObjectRepository attributeContent2ObjectRepository;
    private final TriggerAssociationRepository triggerAssociationRepository;

    @SuppressWarnings("java:S107") // one repository per kind of dependent row
    public ObjectDependentsStore(AdvisoryLocks advisoryLocks, OwnerAssociationRepository ownerAssociationRepository,
            GroupAssociationRepository groupAssociationRepository, CommentRepository commentRepository,
            ComplianceProfileAssociationRepository complianceProfileAssociationRepository,
            PendingNotificationRepository pendingNotificationRepository,
            AttributeContent2ObjectRepository attributeContent2ObjectRepository,
            TriggerAssociationRepository triggerAssociationRepository) {
        this.advisoryLocks = advisoryLocks;
        this.ownerAssociationRepository = ownerAssociationRepository;
        this.groupAssociationRepository = groupAssociationRepository;
        this.commentRepository = commentRepository;
        this.complianceProfileAssociationRepository = complianceProfileAssociationRepository;
        this.pendingNotificationRepository = pendingNotificationRepository;
        this.attributeContent2ObjectRepository = attributeContent2ObjectRepository;
        this.triggerAssociationRepository = triggerAssociationRepository;
    }

    /**
     * Takes every comment lock first and every compliance-association lock second, the order the other deletion paths
     * use. A racing comment or association insert therefore either commits first and is removed, or waits and finds the
     * object gone.
     *
     * @apiNote The caller deletes the objects in the same transaction. Beforehand the caller clears the owner reference
     * and the groups collection of a managed object, so the persistence context keeps no reference to a deleted row.
     */
    public void purge(Resource resource, List<UUID> objectUuids) {
        if (objectUuids.isEmpty()) {
            return;
        }
        List<String> commentLockKeys = objectUuids
                .stream()
                .map(uuid -> ObjectLockKeys.comments(resource, uuid))
                .toList();
        List<String> complianceAssociationLockKeys = objectUuids
                .stream()
                .map(uuid -> ObjectLockKeys.complianceProfileAssociations(resource, uuid))
                .toList();
        advisoryLocks.lockAll(commentLockKeys);
        advisoryLocks.lockAll(complianceAssociationLockKeys);
        ownerAssociationRepository.deleteByResourceAndObjectUuidIn(resource, objectUuids);
        groupAssociationRepository.deleteByResourceAndObjectUuidIn(resource, objectUuids);
        commentRepository.deleteAllByResourceAndObjectUuidIn(resource, objectUuids);
        complianceProfileAssociationRepository.deleteByResourceAndObjectUuidIn(resource, objectUuids);
        pendingNotificationRepository.deleteForObjects(resource, objectUuids);
        attributeContent2ObjectRepository.deleteByObjectTypeAndObjectUuidIn(resource, objectUuids);
        triggerAssociationRepository.deleteByResourceAndObjectUuidIn(resource, objectUuids);
    }
}
