package com.otilm.core.service.writer;

import com.otilm.core.dao.repository.AcmeProfileRepository;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.AuditorAware;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer bean for ACME Profile changes made in one statement.
 */
@Service
public class AcmeProfileWriter {

    private final AcmeProfileRepository acmeProfileRepository;
    private final AuditorAware<String> auditorAware;

    public AcmeProfileWriter(AcmeProfileRepository acmeProfileRepository, AuditorAware<String> auditorAware) {
        this.acmeProfileRepository = acmeProfileRepository;
        this.auditorAware = auditorAware;
    }

    /**
     * Removes the RA Profiles being deleted as the default of the ACME Profiles that use them, recording the caller as
     * their author. The ACME Profiles are locked in UUID order first, before the caller writes any RA Profile row, as
     * every other path that locks both takes them; the profiles keep every other change committed meanwhile. A profile
     * moved to one of the RA Profiles after the lock was taken is left as it is, so that no profile is locked out of
     * order, and the deletion of that RA Profile then fails.
     */
    @Transactional
    public void removeDefaultRaProfiles(Collection<UUID> raProfileUuids) {
        if (raProfileUuids.isEmpty()) {
            return;
        }
        List<UUID> lockedAcmeProfileUuids = acmeProfileRepository.lockByRaProfileUuids(raProfileUuids);
        if (lockedAcmeProfileUuids.isEmpty()) {
            return;
        }
        String author = auditorAware.getCurrentAuditor().orElse(null);
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        acmeProfileRepository.removeDefaultRaProfiles(lockedAcmeProfileUuids, raProfileUuids, author, now);
    }
}
