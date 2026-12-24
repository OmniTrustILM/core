package com.otilm.core.service.writer;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.service.store.AdvisoryLocks;
import com.otilm.core.service.store.ObjectDependentsStore;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * A certificate request belongs to the certificate it was submitted for, so it is deleted when that certificate is
 * deleted or stops referring to it. A request stored before the platform recorded what it asks for gets that recorded
 * here once it is read again.
 */
@Writer
public class CertificateRequestWriter {

    private final CertificateRequestRepository certificateRequestRepository;
    private final AdvisoryLocks advisoryLocks;
    private final ObjectDependentsStore dependentsStore;

    public CertificateRequestWriter(CertificateRequestRepository certificateRequestRepository,
            AdvisoryLocks advisoryLocks, ObjectDependentsStore dependentsStore) {
        this.certificateRequestRepository = certificateRequestRepository;
        this.advisoryLocks = advisoryLocks;
        this.dependentsStore = dependentsStore;
    }

    /**
     * Deletes the given requests no certificate refers to, with the rows that name them. A referenced request is kept:
     * the previous release may share one during a rolling update. The lock makes concurrent deleters of one request's
     * certificates look in turn, so the last one deletes it.
     */
    public int deleteUnreferenced(Collection<UUID> certificateRequestUuids) {
        if (certificateRequestUuids.isEmpty()) {
            return 0;
        }
        advisoryLocks
                .lockAll(certificateRequestUuids
                        .stream()
                        .map(requestUuid -> "certificate-request:" + requestUuid)
                        .toList());
        List<UUID> unreferencedRequestUuids = certificateRequestRepository
                .findUuidsWithoutCertificate(certificateRequestUuids);
        if (unreferencedRequestUuids.isEmpty()) {
            return 0;
        }
        dependentsStore.purge(Resource.CERTIFICATE_REQUEST, unreferencedRequestUuids);
        return certificateRequestRepository.deleteByUuidIn(unreferencedRequestUuids);
    }

    /**
     * Records the key usage an X.509 request asks for on a request that holds none, as one stored before the platform
     * recorded it does. A key usage already recorded is kept.
     */
    public void recordKeyUsage(UUID certificateRequestUuid, int keyUsageBitMask) {
        certificateRequestRepository
                .recordKeyUsageWhereNone(certificateRequestUuid, keyUsageBitMask, OffsetDateTime.now());
    }
}
