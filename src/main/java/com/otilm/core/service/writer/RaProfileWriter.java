package com.otilm.core.service.writer;

import com.otilm.core.dao.repository.RaProfileRepository;
import java.util.Collection;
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
     * Deactivates ACME on the RA Profiles that still use one of the ACME Profiles, recording the caller as their
     * author. The RA Profiles are locked in UUID order first, so that a deletion of several ACME Profiles takes them in
     * the order an RA Profile deletion does, and before the ACME Profiles themselves are deleted.
     */
    @Transactional
    public void removeAcmeProfiles(Collection<UUID> acmeProfileUuids) {
        if (acmeProfileUuids.isEmpty()) {
            return;
        }
        raProfileRepository.lockByAcmeProfileUuids(acmeProfileUuids);
        raProfileRepository.removeAcmeProfiles(acmeProfileUuids, auditorAware.getCurrentAuditor().orElse(null));
    }
}
