package com.otilm.core.service.writer;

import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;

@Writer
public class SigningProfileWriter {

    private final SigningProfileVersionRepository signingProfileVersionRepository;

    @Autowired
    public SigningProfileWriter(SigningProfileVersionRepository signingProfileVersionRepository) {
        this.signingProfileVersionRepository = signingProfileVersionRepository;
    }

    public void deleteAllVersionsBySigningProfileUuid(UUID signingProfileUuid) {
        signingProfileVersionRepository.deleteAllBySigningProfileUuid(signingProfileUuid);
    }
}
