package com.otilm.core.service.writer;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.service.handler.SubtreeRevalidation;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes trusted certificate rows and the {@code trusted_ca} flag they derive; the certificate update keeps setting the
 * flag itself and calls {@link #syncValidationPurpose} for the row.
 *
 * <p>
 * Methods use the default propagation ({@code REQUIRED}): they join an ambient transaction or open one. A change of the
 * validation purpose publishes the subtree revalidation inside that transaction, since its listener runs only after
 * commit. {@code trusted_ca} is written only for CA and self-signed certificates, the ones whose flag is not
 * {@code null}; trust rows imported for end-entity certificates leave it alone.
 */
@Service
@RequiredArgsConstructor
public class TrustedCertificateWriter {

    private final TrustedCertificateRepository trustedCertificateRepository;
    private final TrustedCertificateSyncRepository trustedCertificateSyncRepository;
    private final X509CertificateRepository x509CertificateRepository;
    private final SubtreeRevalidation subtreeRevalidation;

    @Transactional
    public TrustedCertificate insert(X509CertificateEntity certificate, boolean validation, boolean platform,
            TrustedCertificatePlatformState state) {
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        TrustedCertificate row = new TrustedCertificate();
        row.setCertificateUuid(certificate.getUuid());
        row.setValidation(validation);
        row.setPlatform(platform);
        row.setPlatformState(state);
        row.setCreatedAt(now);
        row.setUpdatedAt(now);
        TrustedCertificate saved = trustedCertificateRepository.saveAndFlush(row);
        // Only a validation purpose writes the flag: a platform-only row never takes away validation trust.
        if (validation) {
            writeTrustedCa(certificate.getUuid(), true);
        }
        return saved;
    }

    /**
     * Brings the validation purpose of a certificate's trust row in line with a {@code trusted_ca} change the caller
     * has already made and published the revalidation for: adds a validation row, or drops the purpose and deletes a
     * row left without one. It never writes {@code trusted_ca} itself, so the caller's certificate stays attached.
     */
    @Transactional
    public void syncValidationPurpose(UUID certificateUuid, boolean validation) {
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(certificateUuid).orElse(null);
        if (validation) {
            if (row == null) {
                OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
                TrustedCertificate created = new TrustedCertificate();
                created.setCertificateUuid(certificateUuid);
                created.setValidation(true);
                created.setCreatedAt(now);
                created.setUpdatedAt(now);
                trustedCertificateRepository.save(created);
            } else if (!row.isValidation()) {
                row.setValidation(true);
                row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
                trustedCertificateRepository.save(row);
            }
            return;
        }
        if (row == null || !row.isValidation()) {
            return;
        }
        if (row.isPlatform() || row.isPlatformRemovalPending()) {
            row.setValidation(false);
            row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
            trustedCertificateRepository.save(row);
        } else {
            trustedCertificateRepository.delete(row);
        }
    }

    /**
     * Replaces the purposes of a trust row. Adding the platform purpose records the row as pending on the platform in
     * the same transaction, so it is never trusted for the platform without a state. Dropping the platform purpose
     * keeps the row with its removal pending until the platform confirms it, and adding it back cancels that removal.
     * Call it to drop the platform purpose only where platform trust is managed; elsewhere delete the row.
     *
     * @return the removal this call started when the locked row held the platform purpose it drops, which the caller
     * sends to the platform; empty otherwise. The caller's earlier read of the row can predate an Add that restored the
     * purpose.
     * @throws IllegalArgumentException when no purpose would be left and no platform removal is pending; dropping the
     * last purpose is a removal
     */
    @Transactional
    public Optional<PendingRemoval> setPurposes(UUID trustUuid, boolean validation, boolean platform) {
        TrustedCertificate row = trustedCertificateRepository.findByUuidForUpdate(trustUuid).orElseThrow();
        Optional<PendingRemoval> started = !platform && row.isPlatform()
                ? Optional.of(new PendingRemoval(row.getPlatformUuid()))
                : Optional.empty();
        boolean removalPending = !platform && (row.isPlatform() || row.isPlatformRemovalPending());
        if (!validation && !platform && !removalPending) {
            throw new IllegalArgumentException("Trusted certificate %s would keep no purpose".formatted(trustUuid));
        }
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        if (platform && !row.isPlatform()) {
            row.setPlatformState(TrustedCertificatePlatformState.PENDING);
            row.setPlatformStateMessage(null);
            row.setPlatformStateCheckedAt(now);
        }
        boolean validationChanged = row.isValidation() != validation;
        row.setValidation(validation);
        row.setPlatform(platform);
        row.setPlatformRemovalPending(removalPending);
        row.setUpdatedAt(now);
        trustedCertificateRepository.saveAndFlush(row);
        if (validationChanged) {
            writeTrustedCa(row.getCertificateUuid(), validation);
        }
        return started;
    }

    /**
     * Ends a platform removal that left nothing on the platform, for a row that keeps a purpose. The row's platform
     * identity and observed state go with it.
     *
     * @throws IllegalArgumentException when the row keeps no purpose; such a row is deleted instead
     */
    @Transactional
    public void clearRemovalPending(UUID trustUuid) {
        TrustedCertificate row = trustedCertificateRepository.findById(trustUuid).orElseThrow();
        if (!row.isValidation() && !row.isPlatform()) {
            throw new IllegalArgumentException("Trusted certificate %s would keep no purpose".formatted(trustUuid));
        }
        row.setPlatformRemovalPending(false);
        if (!row.isPlatform()) {
            row.setPlatformUuid(null);
            row.setPlatformState(null);
            row.setPlatformStateMessage(null);
            row.setPlatformStateCheckedAt(null);
        }
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.save(row);
    }

    /**
     * Ends a platform removal the platform has confirmed: a row left without purpose is deleted, one that keeps
     * validation stays without its platform identity. The confirmation was read before this call, so the row is locked
     * and checked again: one gone, restored or no longer pending in the meantime is left as it is.
     */
    @Transactional
    public void settleConfirmedRemoval(UUID trustUuid) {
        TrustedCertificate row = trustedCertificateRepository.findByUuidForUpdate(trustUuid).orElse(null);
        if (row == null || !row.isPlatformRemovalPending() || row.isPlatform()) {
            return;
        }
        if (!row.isValidation()) {
            trustedCertificateRepository.delete(row);
            return;
        }
        row.setPlatformRemovalPending(false);
        row.setPlatformUuid(null);
        row.setPlatformState(null);
        row.setPlatformStateMessage(null);
        row.setPlatformStateCheckedAt(null);
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.save(row);
    }

    /**
     * Records a platform state read before this call, unless the row's platform intent changed since: a state read for
     * a platform row never lands on one whose removal started meanwhile, nor the other way round.
     */
    @Transactional
    public boolean recordObservedIfIntentUnchanged(UUID trustUuid, boolean platform, boolean platformRemovalPending,
            TrustedCertificatePlatformState state, String message, OffsetDateTime checkedAt) {
        return trustedCertificateRepository
                .updateObservedIfIntentUnchanged(trustUuid, platform, platformRemovalPending, state, message,
                        checkedAt) == 1;
    }

    /**
     * Removes all trust from a row as it stands under its lock: a row the platform may hold has its removal marked
     * pending, any other is deleted, so a platform purpose an update added after the caller read the row is not lost.
     *
     * @return what the locked row held when its removal is now pending on the platform; empty when the row was deleted
     * or is gone
     */
    @Transactional
    public Optional<PendingRemoval> removeAllTrust(UUID trustUuid, boolean platformManaged) {
        Optional<TrustedCertificate> row = trustedCertificateRepository.findByUuidForUpdate(trustUuid);
        if (row.isEmpty()) {
            return Optional.empty();
        }
        if (platformManaged && (row.get().isPlatform() || row.get().isPlatformRemovalPending())) {
            PendingRemoval locked = new PendingRemoval(row.get().getPlatformUuid());
            pendRemoval(row.get());
            return Optional.of(locked);
        }
        deleteRow(row.get());
        return Optional.empty();
    }

    /**
     * A row whose platform removal is now pending, as it stood under its lock.
     *
     * @param platformUuid the platform's identifier of its certificate; {@code null} when none was recorded
     */
    public record PendingRemoval(String platformUuid) {
    }

    /**
     * Records that the platform is removing a certificate whose removal is still pending. A removal ILM marked failed
     * stays failed: while the platform still lists the certificate, Re-apply is its retry, and only the platform's
     * confirmation ends it.
     */
    @Transactional
    public void recordRemovingUnlessRemovalFailed(UUID trustUuid, OffsetDateTime checkedAt) {
        trustedCertificateRepository
                .updateRemovingUnlessRemovalFailed(trustUuid, TrustedCertificatePlatformState.REMOVING,
                        TrustedCertificatePlatformState.REMOVAL_FAILED, checkedAt);
    }

    @Transactional
    public void markRemovalPending(UUID trustUuid) {
        pendRemoval(trustedCertificateRepository.findById(trustUuid).orElseThrow());
    }

    private void pendRemoval(TrustedCertificate row) {
        boolean hadValidation = row.isValidation();
        row.setValidation(false);
        row.setPlatform(false);
        row.setPlatformRemovalPending(true);
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.saveAndFlush(row);
        if (hadValidation) {
            writeTrustedCa(row.getCertificateUuid(), false);
        }
    }

    @Transactional
    public void delete(UUID trustUuid) {
        deleteRow(trustedCertificateRepository.findById(trustUuid).orElseThrow());
    }

    private void deleteRow(TrustedCertificate row) {
        boolean hadValidation = row.isValidation();
        UUID certificateUuid = row.getCertificateUuid();
        trustedCertificateRepository.delete(row);
        trustedCertificateRepository.flush();
        if (hadValidation) {
            writeTrustedCa(certificateUuid, false);
        }
    }

    /**
     * Records the uuid the platform answered a create with, unless the row lost its platform purpose while the platform
     * stored the certificate, as a Remove running meanwhile leaves it.
     *
     * @return false when the row is gone or no longer trusted for the platform
     */
    @Transactional
    public boolean recordPlatformUuidWhileTrustedForThePlatform(UUID trustUuid, String platformUuid) {
        return trustedCertificateRepository.updatePlatformUuidWhereTrustedForThePlatform(trustUuid, platformUuid) == 1;
    }

    /**
     * Keeps the removal Re-apply retries for a certificate the platform still holds after its row lost the platform
     * purpose: a create a Remove overtook could not be undone. A row gone meanwhile is recreated holding nothing but
     * the pending removal; a row trusted for the platform again is left as it is. Without a platform uuid, Re-apply
     * finds the certificate by fingerprint.
     */
    @Transactional
    public void keepRemovalToRetry(UUID certificateUuid, String platformUuid, String message,
            OffsetDateTime checkedAt) {
        keepRemoval(certificateUuid, platformUuid, TrustedCertificatePlatformState.REMOVAL_FAILED, message, checkedAt);
    }

    /**
     * Keeps a pending removal for a certificate the platform may still hold after its row lost the platform purpose, in
     * the given state: {@code REMOVING} while a deployment carries the delete, {@code REMOVAL_FAILED} for Re-apply.
     */
    @Transactional
    public void keepPendingRemoval(UUID certificateUuid, String platformUuid, TrustedCertificatePlatformState state,
            String message, OffsetDateTime checkedAt) {
        keepRemoval(certificateUuid, platformUuid, state, message, checkedAt);
    }

    private void keepRemoval(UUID certificateUuid, String platformUuid, TrustedCertificatePlatformState state,
            String message, OffsetDateTime checkedAt) {
        TrustedCertificate row = trustedCertificateRepository
                .findByCertificateUuidForUpdate(certificateUuid)
                .orElseGet(() -> newRow(certificateUuid, checkedAt));
        if (row.isPlatform()) {
            return;
        }
        row.setPlatformRemovalPending(true);
        if (platformUuid != null) {
            row.setPlatformUuid(platformUuid);
        }
        row.setPlatformState(state);
        row.setPlatformStateMessage(message);
        row.setPlatformStateCheckedAt(checkedAt);
        row.setUpdatedAt(checkedAt);
        trustedCertificateRepository.saveAndFlush(row);
    }

    private static TrustedCertificate newRow(UUID certificateUuid, OffsetDateTime createdAt) {
        TrustedCertificate row = new TrustedCertificate();
        row.setCertificateUuid(certificateUuid);
        row.setCreatedAt(createdAt);
        return row;
    }

    @Transactional
    public void recordPlatformUuid(UUID trustUuid, String platformUuid) {
        TrustedCertificate row = trustedCertificateRepository.findById(trustUuid).orElseThrow();
        row.setPlatformUuid(platformUuid);
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.save(row);
    }

    @Transactional
    public void recordObserved(UUID trustUuid, TrustedCertificatePlatformState state, String message,
            OffsetDateTime checkedAt) {
        trustedCertificateRepository.updateObserved(trustUuid, state, message, checkedAt);
    }

    /**
     * Records the outcome of a comparison with the platform. The migration inserts the single row; a schema built from
     * the entities has none, so a missing row is created.
     */
    @Transactional
    public void recordSync(boolean initialImportDone, OffsetDateTime lastSuccessfulCheckAt, String lastError) {
        TrustedCertificateSync sync = trustedCertificateSyncRepository
                .findById(TrustedCertificateSync.SINGLETON_UUID)
                .orElseGet(() -> {
                    TrustedCertificateSync created = new TrustedCertificateSync();
                    created.setUuid(TrustedCertificateSync.SINGLETON_UUID);
                    return created;
                });
        sync.setInitialImportDone(initialImportDone);
        sync.setLastSuccessfulCheckAt(lastSuccessfulCheckAt);
        sync.setLastError(lastError);
        trustedCertificateSyncRepository.save(sync);
    }

    /**
     * Sets {@code trusted_ca} on a CA or self-signed certificate and, when the flag changes, queues the revalidation of
     * its subtree. The certificate is read again after the update, which clears the persistence context, so the
     * revalidation sees it attached to this transaction.
     */
    private void writeTrustedCa(UUID certificateUuid, boolean trusted) {
        X509CertificateEntity certificate = x509CertificateRepository.findByUuid(certificateUuid).orElseThrow();
        if (certificate.getTrustedCa() == null || certificate.getTrustedCa() == trusted) {
            return;
        }
        x509CertificateRepository.updateTrustedCa(certificateUuid, trusted);
        X509CertificateEntity updated = x509CertificateRepository.findByUuid(certificateUuid).orElseThrow();
        subtreeRevalidation.publishFor(updated);
    }
}
