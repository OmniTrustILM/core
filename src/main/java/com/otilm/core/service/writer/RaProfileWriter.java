package com.otilm.core.service.writer;

import com.otilm.core.dao.repository.RaProfileRepository;
import java.util.UUID;

/**
 * Writer bean for RA Profile changes made in one statement.
 */
@Writer
public class RaProfileWriter {

    private final RaProfileRepository raProfileRepository;

    public RaProfileWriter(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    /**
     * Deactivates ACME on the RA Profiles that still use the ACME Profile, recording the given author on them.
     */
    public void removeAcmeProfile(UUID acmeProfileUuid, String author) {
        raProfileRepository.removeAcmeProfile(acmeProfileUuid, author);
    }
}
