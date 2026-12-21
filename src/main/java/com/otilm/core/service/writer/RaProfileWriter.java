package com.otilm.core.service.writer;

import com.otilm.core.dao.repository.RaProfileRepository;
import java.util.UUID;
import org.springframework.data.domain.AuditorAware;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer bean for RA Profile changes made in one statement.
 */
@Service
public class RaProfileWriter {

    private final RaProfileRepository raProfileRepository;
    private final AuditorAware<String> auditorAware;

    public RaProfileWriter(RaProfileRepository raProfileRepository, AuditorAware<String> auditorAware) {
        this.raProfileRepository = raProfileRepository;
        this.auditorAware = auditorAware;
    }

    /**
     * Deactivates ACME on the RA Profiles that still use the ACME Profile, recording the caller as their author.
     */
    @Transactional
    public void removeAcmeProfile(UUID acmeProfileUuid) {
        raProfileRepository.removeAcmeProfile(acmeProfileUuid, auditorAware.getCurrentAuditor().orElse(null));
    }
}
