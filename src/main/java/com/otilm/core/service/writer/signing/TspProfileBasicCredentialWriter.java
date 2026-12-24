package com.otilm.core.service.writer.signing;

import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.dao.entity.signing.TspProfileBasicCredential;
import com.otilm.core.dao.repository.signing.TspProfileBasicCredentialRepository;
import com.otilm.core.service.writer.Writer;
import java.util.UUID;

@Writer
public class TspProfileBasicCredentialWriter {

    private final TspProfileBasicCredentialRepository repository;

    public TspProfileBasicCredentialWriter(TspProfileBasicCredentialRepository repository) {
        this.repository = repository;
    }

    public TspProfileBasicCredential insert(@Sensitive TspProfileBasicCredential row) {
        return repository.saveAndFlush(row);
    }

    public TspProfileBasicCredential update(@Sensitive TspProfileBasicCredential row) {
        return repository.saveAndFlush(row);
    }

    public void deleteByUuid(UUID uuid) {
        repository.deleteByUuid(uuid);
    }
}
