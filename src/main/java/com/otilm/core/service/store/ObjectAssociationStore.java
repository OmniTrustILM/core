package com.otilm.core.service.store;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.OwnerAssociation;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import java.util.UUID;

/** The orchestrator resolves the owner before the writer starts its transaction. */
@Store
public class ObjectAssociationStore {

    private final OwnerAssociationRepository ownerAssociationRepository;

    public ObjectAssociationStore(OwnerAssociationRepository ownerAssociationRepository) {
        this.ownerAssociationRepository = ownerAssociationRepository;
    }

    public void assignFirstOwner(Resource resource, UUID objectUuid, UUID ownerUuid, String ownerUsername) {
        OwnerAssociation association = new OwnerAssociation();
        association.setResource(resource);
        association.setObjectUuid(objectUuid);
        association.setOwnerUuid(ownerUuid);
        association.setOwnerUsername(ownerUsername);
        ownerAssociationRepository.save(association);
    }
}
