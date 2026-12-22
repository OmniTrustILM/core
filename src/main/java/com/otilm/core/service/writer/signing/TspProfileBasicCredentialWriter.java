package com.otilm.core.service.writer.signing;

import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.dao.entity.signing.TspProfileBasicCredential;
import com.otilm.core.dao.repository.signing.TspProfileBasicCredentialRepository;
import com.otilm.core.service.store.NewSecret;
import com.otilm.core.service.store.SecretStore;
import com.otilm.core.service.writer.Writer;
import java.util.UUID;
import org.springframework.transaction.annotation.Transactional;

@Writer
public class TspProfileBasicCredentialWriter {

    private final TspProfileBasicCredentialRepository repository;
    private final SecretStore secretStore;

    public TspProfileBasicCredentialWriter(TspProfileBasicCredentialRepository repository, SecretStore secretStore) {
        this.repository = repository;
        this.secretStore = secretStore;
    }

    /** The credential and its secret commit or roll back together. */
    @Transactional(rollbackFor = Exception.class)
    public CreatedBasicCredential create(@Sensitive NewBasicCredential newCredential, @Sensitive NewSecret newSecret) {
        UUID secretUuid = secretStore.create(newSecret);
        TspProfileBasicCredential credential = new TspProfileBasicCredential();
        credential.setTspProfileUuid(newCredential.tspProfileUuid());
        credential.setUsername(newCredential.username());
        credential.setSecretUuid(secretUuid);
        credential.setMappedUserUuid(newCredential.mappedUserUuid());
        UUID credentialUuid = repository.saveAndFlush(credential).getUuid();
        return new CreatedBasicCredential(credentialUuid, secretUuid);
    }

    public TspProfileBasicCredential update(@Sensitive TspProfileBasicCredential row) {
        return repository.saveAndFlush(row);
    }

    public void deleteByUuid(UUID uuid) {
        repository.deleteByUuid(uuid);
    }
}
