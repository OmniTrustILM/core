package com.otilm.core.service.trust;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Imports one certificate the platform trusts, in a transaction of its own. */
@Component
@RequiredArgsConstructor
public class TrustedCertificateImporter {

    private final TrustedCertificateRepository trustedCertificateRepository;
    private final TrustedCertificateWriter writer;
    private final CertificateInternalService certificateInternalService;
    private final TrustedCertificateAuditor auditor;

    /**
     * Imports a certificate the platform trusts and Core does not: the inventory certificate with its fingerprint is
     * linked, archived included, or persisted as discovery persists one, without upload triggers or an owner. A row
     * that trusts it for validation only gains the platform purpose. The audit record, Core's own, goes once this
     * import commits.
     *
     * @return whether the certificate was imported; false when it is already platform trust
     * @throws IllegalStateException when the inventory cannot store the certificate
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean importRecord(PlatformRecord platformRecord, OffsetDateTime now) {
        Optional<X509Certificate> parsed = PlatformRecord.parse(platformRecord.content());
        if (parsed.isEmpty()) {
            return false;
        }
        Certificate certificate;
        try {
            certificate = certificateInternalService.createDiscoveredCertificateAtomic(parsed.get()).certificate();
        } catch (NoSuchAlgorithmException | CertificateEncodingException | NotFoundException e) {
            // thrown, so the comparison reports it and the content stored for it rolls back
            throw new IllegalStateException("Could not store platform trusted certificate " + platformRecord.uuid(), e);
        }

        // locked, so platform trust added and removed meanwhile is seen as it ends, not cancelled by this import
        Optional<TrustedCertificate> existing = trustedCertificateRepository
                .findByCertificateUuidForUpdate(certificate.getUuid());
        UUID trustUuid;
        boolean created = existing.isEmpty();
        if (created) {
            trustUuid = writer
                    .insert(X509CertificateEntity.from(certificate), false, true, platformRecord.state())
                    .getUuid();
        } else if (existing.get().isPlatform() || existing.get().isPlatformRemovalPending()) {
            // gained platform intent after the rows were read; the next comparison sees it
            return false;
        } else {
            trustUuid = existing.get().getUuid();
            writer.addPurposes(trustUuid, false, true);
        }
        writer.recordPlatformUuid(trustUuid, platformRecord.uuid());
        writer.recordObserved(trustUuid, platformRecord.state(), PlatformStateMessages.observed(platformRecord), now);
        if (created) {
            auditor
                    .recordImportAfterCommit(Operation.CREATE, trustUuid,
                            "Imported from the platform as platform trust");
        } else {
            auditor.recordImportAfterCommit(Operation.UPDATE, trustUuid, "Platform purpose imported from the platform");
        }
        return true;
    }
}
