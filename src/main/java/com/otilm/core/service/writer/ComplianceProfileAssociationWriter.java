package com.otilm.core.service.writer;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.service.store.AdvisoryLocks;
import com.otilm.core.service.store.ObjectExistenceStore;
import com.otilm.core.service.store.ObjectLockKeys;
import java.util.Collection;
import java.util.UUID;

/**
 * An association names its object without a foreign key, so whoever deletes the object removes its associations, in the
 * transaction of the delete.
 */
@Writer
public class ComplianceProfileAssociationWriter {

    private final ComplianceProfileAssociationRepository complianceProfileAssociationRepository;
    private final AdvisoryLocks advisoryLocks;
    private final ObjectExistenceStore existenceStore;

    public ComplianceProfileAssociationWriter(
            ComplianceProfileAssociationRepository complianceProfileAssociationRepository, AdvisoryLocks advisoryLocks,
            ObjectExistenceStore existenceStore) {
        this.complianceProfileAssociationRepository = complianceProfileAssociationRepository;
        this.advisoryLocks = advisoryLocks;
        this.existenceStore = existenceStore;
    }

    /**
     * The advisory lock serializes this insert against {@link #deleteAllForObject}, and the object is looked up only
     * once the lock is held: an object deleted meanwhile is then seen as missing, so no association to it is saved.
     */
    public ComplianceProfileAssociation create(UUID complianceProfileUuid, Resource resource, UUID objectUuid)
            throws NotFoundException, AlreadyExistException {
        advisoryLocks.lock(ObjectLockKeys.complianceProfileAssociations(resource, objectUuid));
        existenceStore.requireExisting(resource, objectUuid);
        if (complianceProfileAssociationRepository
                .existsByComplianceProfileUuidAndResourceAndObjectUuid(complianceProfileUuid, resource, objectUuid)) {
            throw new AlreadyExistException("Compliance profile is already associated to %s with UUID %s"
                    .formatted(resource.getLabel(), objectUuid));
        }

        ComplianceProfileAssociation association = new ComplianceProfileAssociation();
        association.setComplianceProfileUuid(complianceProfileUuid);
        association.setResource(resource);
        association.setObjectUuid(objectUuid);
        return complianceProfileAssociationRepository.save(association);
    }

    public int delete(UUID complianceProfileUuid, Resource resource, UUID objectUuid) {
        return complianceProfileAssociationRepository
                .deleteByComplianceProfileUuidAndResourceAndObjectUuid(complianceProfileUuid, resource, objectUuid);
    }

    public int deleteAllOfProfile(UUID complianceProfileUuid) {
        return complianceProfileAssociationRepository.deleteByComplianceProfileUuid(complianceProfileUuid);
    }

    public int deleteAllForObject(Resource resource, UUID objectUuid) {
        advisoryLocks.lock(ObjectLockKeys.complianceProfileAssociations(resource, objectUuid));
        return complianceProfileAssociationRepository.deleteByResourceAndObjectUuid(resource, objectUuid);
    }

    public int deleteAllForObjects(Resource resource, Collection<UUID> objectUuids) {
        if (objectUuids.isEmpty()) {
            return 0;
        }
        advisoryLocks
                .lockAll(objectUuids
                        .stream()
                        .map(objectUuid -> ObjectLockKeys.complianceProfileAssociations(resource, objectUuid))
                        .toList());
        return complianceProfileAssociationRepository.deleteByResourceAndObjectUuidIn(resource, objectUuids);
    }
}
