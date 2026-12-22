package com.otilm.core.service.store;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.SecretVersion;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.dao.repository.SecretVersionRepository;
import java.util.UUID;

@Store
public class SecretStore {

    private final SecretRepository secretRepository;
    private final SecretVersionRepository secretVersionRepository;
    private final ObjectAssociationStore objectAssociationStore;

    public SecretStore(SecretRepository secretRepository, SecretVersionRepository secretVersionRepository,
            ObjectAssociationStore objectAssociationStore) {
        this.secretRepository = secretRepository;
        this.secretVersionRepository = secretVersionRepository;
        this.objectAssociationStore = objectAssociationStore;
    }

    /** The secret starts inactive, because only its CREATE action puts the content into the vault. */
    public UUID create(@Sensitive NewSecret newSecret) {
        SecretVersion firstVersion = new SecretVersion();
        firstVersion.setVersion(1);
        firstVersion.setFingerprint(newSecret.fingerprint());
        secretVersionRepository.save(firstVersion);

        Secret secret = new Secret();
        secret.setName(newSecret.name());
        secret.setType(newSecret.type());
        secret.setState(SecretState.INACTIVE);
        secret.setSourceVaultProfileUuid(newSecret.sourceVaultProfileUuid());
        secret.setLatestVersionUuid(firstVersion.getUuid());
        secretRepository.save(secret);

        firstVersion.setSecretUuid(secret.getUuid());
        secretVersionRepository.save(firstVersion);

        objectAssociationStore
                .assignFirstOwner(Resource.SECRET, secret.getUuid(), newSecret.ownerUuid(), newSecret.ownerUsername());
        return secret.getUuid();
    }
}
