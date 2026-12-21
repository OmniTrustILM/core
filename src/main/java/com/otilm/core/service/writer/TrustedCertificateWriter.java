package com.otilm.core.service.writer;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificateApplyState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.service.handler.SubtreeRevalidation;
import jakarta.persistence.EntityManager;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes trusted certificate rows and the {@code trusted_ca} flag they derive.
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
    private final EntityManager entityManager;
    private final ClusterOperationSynchronizer synchronizer;

    /**
     * Serializes the first trust row of a certificate with a writer that locks the certificate before it adds that row,
     * such as an RA Profile switch that also trusts it: the row's unique key would otherwise be locked before the
     * certificate by one and after it by the other.
     */
    @Transactional
    public void lockTheFirstTrustRow(UUID certificateUuid) {
        synchronizer.lock("trusted-certificate-first-row:" + certificateUuid);
    }

    @Transactional
    public TrustedCertificate insert(X509CertificateEntity certificate, boolean validation, boolean platform,
            TrustedCertificatePlatformState state) {
        lockTheFirstTrustRow(certificate.getUuid());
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
        TrustedCertificate row = lockedRow(trustUuid).orElseThrow();
        Optional<PendingRemoval> started = !platform && row.isPlatform()
                ? Optional.of(new PendingRemoval(row.getPlatformUuid()))
                : Optional.empty();
        boolean removalPending = !platform && (row.isPlatform() || row.isPlatformRemovalPending());
        if (!validation && !platform && !removalPending) {
            throw new IllegalArgumentException("Trusted certificate %s would keep no purpose".formatted(trustUuid));
        }
        applyPurposes(row, validation, platform, removalPending);
        return started;
    }

    /**
     * Adds purposes to a row as it stands under its lock, so a purpose another operation changed in the meantime is
     * kept as that operation left it. Adding the platform purpose ends a pending removal and records the row as pending
     * on the platform.
     */
    @Transactional
    public void addPurposes(UUID trustUuid, boolean validation, boolean platform) {
        TrustedCertificate row = lockedRow(trustUuid).orElseThrow();
        boolean keepsPlatform = row.isPlatform() || platform;
        boolean removalPending = !keepsPlatform && row.isPlatformRemovalPending();
        applyPurposes(row, row.isValidation() || validation, keepsPlatform, removalPending);
    }

    /**
     * Drops purposes from a row as it stands under its lock. Dropping the platform purpose starts its removal; a row
     * left with no purpose and no removal pending is deleted.
     */
    @Transactional
    public void dropPurposes(UUID trustUuid, boolean validation, boolean platform) {
        TrustedCertificate row = lockedRow(trustUuid).orElseThrow();
        boolean keepsValidation = row.isValidation() && !validation;
        boolean keepsPlatform = row.isPlatform() && !platform;
        boolean removalPending = !keepsPlatform && (row.isPlatform() || row.isPlatformRemovalPending());
        if (!keepsValidation && !keepsPlatform && !removalPending) {
            deleteRow(row);
            return;
        }
        applyPurposes(row, keepsValidation, keepsPlatform, removalPending);
    }

    private void applyPurposes(TrustedCertificate row, boolean validation, boolean platform, boolean removalPending) {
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
    }

    /**
     * Ends a platform removal that left nothing on the platform, for a row that keeps a purpose. The row's platform
     * identity and observed state go with it.
     *
     * @throws IllegalArgumentException when the row keeps no purpose; such a row is deleted instead
     */
    @Transactional
    public void clearRemovalPending(UUID trustUuid) {
        TrustedCertificate row = lockedRow(trustUuid).orElseThrow();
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
     *
     * @return whether the removal was ended
     */
    @Transactional
    public boolean settleConfirmedRemoval(UUID trustUuid) {
        TrustedCertificate row = lockedRow(trustUuid).orElse(null);
        if (row == null || !row.isPlatformRemovalPending() || row.isPlatform()) {
            return false;
        }
        if (!row.isValidation()) {
            trustedCertificateRepository.delete(row);
            return true;
        }
        row.setPlatformRemovalPending(false);
        row.setPlatformUuid(null);
        row.setPlatformState(null);
        row.setPlatformStateMessage(null);
        row.setPlatformStateCheckedAt(null);
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.save(row);
        return true;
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
        Optional<TrustedCertificate> row = lockedRow(trustUuid);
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
     * Gives a row the platform purpose the deployment configuration sets, as the row stands under its lock. What
     * managed platform trust left on the row, its platform identity, state and pending removal, is cleared. No platform
     * state is set, since no platform confirms anything here, and validation and {@code trusted_ca} stay as they are.
     *
     * @return {@code UNCHANGED} when the row already had exactly that; {@code MISSING} when the row is gone, so the
     * caller can trust the certificate again
     */
    @Transactional
    public DeploymentTrustChange addDeploymentPlatformTrust(UUID trustUuid) {
        Optional<TrustedCertificate> locked = lockedRow(trustUuid);
        if (locked.isEmpty()) {
            return DeploymentTrustChange.MISSING;
        }
        if (locked.get().isPlatform() && !hasManagedPlatformState(locked.get())) {
            return DeploymentTrustChange.UNCHANGED;
        }
        TrustedCertificate row = locked.get();
        row.setPlatform(true);
        clearManagedPlatformState(row);
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.saveAndFlush(row);
        return DeploymentTrustChange.UPDATED;
    }

    /**
     * Drops the platform purpose the deployment configuration no longer sets, as the row stands under its lock, with
     * what managed platform trust left on it. A row left without validation is deleted; the inventory certificate
     * stays. Unlike a managed drop, no removal is left pending, since no platform would ever confirm it.
     *
     * @return {@code UNCHANGED} when the row had nothing to drop, or is gone
     */
    @Transactional
    public DeploymentTrustChange dropDeploymentPlatformTrust(UUID trustUuid) {
        Optional<TrustedCertificate> locked = lockedRow(trustUuid);
        if (locked.isEmpty() || !locked.get().isPlatform() && !hasManagedPlatformState(locked.get())) {
            return DeploymentTrustChange.UNCHANGED;
        }
        TrustedCertificate row = locked.get();
        if (!row.isValidation()) {
            deleteRow(row);
            return DeploymentTrustChange.DELETED;
        }
        row.setPlatform(false);
        clearManagedPlatformState(row);
        row.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
        trustedCertificateRepository.saveAndFlush(row);
        return DeploymentTrustChange.UPDATED;
    }

    private static boolean hasManagedPlatformState(TrustedCertificate row) {
        return row.isPlatformRemovalPending() || row.getPlatformUuid() != null || row.getPlatformState() != null
                || row.getPlatformStateMessage() != null || row.getPlatformStateCheckedAt() != null;
    }

    private static void clearManagedPlatformState(TrustedCertificate row) {
        row.setPlatformRemovalPending(false);
        row.setPlatformUuid(null);
        row.setPlatformState(null);
        row.setPlatformStateMessage(null);
        row.setPlatformStateCheckedAt(null);
    }

    /** What a write of platform trust from the deployment configuration did to its row. */
    public enum DeploymentTrustChange {
        UNCHANGED,
        UPDATED,
        DELETED,
        /** The row was gone when it was locked. */
        MISSING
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
        pendRemoval(lockedRow(trustUuid).orElseThrow());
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
        deleteRow(lockedRow(trustUuid).orElseThrow());
    }

    /**
     * Deletes a row unless, under its lock, it has the platform purpose: where the deployment configuration sets that
     * purpose, only the bundle sync drops it, so a purpose a sync added after the caller read the row is kept.
     *
     * @return whether the row is gone, also when it was gone already; false when the locked row has the platform
     * purpose
     */
    @Transactional
    public boolean deleteUnlessTrustedForThePlatform(UUID trustUuid) {
        Optional<TrustedCertificate> row = lockedRow(trustUuid);
        if (row.isEmpty()) {
            return true;
        }
        if (row.get().isPlatform()) {
            return false;
        }
        deleteRow(row.get());
        return true;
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
        // It may add the certificate's first row, as insert does
        lockTheFirstTrustRow(certificateUuid);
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

    /**
     * Records the uuid the platform lists a row's certificate under, read before this call: only while the row still
     * holds the uuid then seen ({@code null} for none) and still has platform intent.
     */
    @Transactional
    public void recordPlatformUuidIfUnchanged(UUID trustUuid, String seen, String platformUuid) {
        if (seen == null) {
            trustedCertificateRepository.updatePlatformUuidWhereNone(trustUuid, platformUuid);
        } else {
            trustedCertificateRepository.updatePlatformUuidWhereSeen(trustUuid, seen, platformUuid);
        }
    }

    @Transactional
    public void recordObserved(UUID trustUuid, TrustedCertificatePlatformState state, String message,
            OffsetDateTime checkedAt) {
        trustedCertificateRepository.updateObserved(trustUuid, state, message, checkedAt);
    }

    /** Records a completed comparison with the platform, which also completes the first import. */
    @Transactional
    public void recordSyncSucceeded(OffsetDateTime checkedAt) {
        TrustedCertificateSync sync = syncRecordForUpdate();
        sync.setInitialImportDone(true);
        sync.setLastSuccessfulCheckAt(checkedAt);
        sync.setLastError(null);
        trustedCertificateSyncRepository.save(sync);
    }

    /** Records why a comparison failed; when the last one succeeded and whether the import has run stay as they are. */
    @Transactional
    public void recordSyncFailed(String error) {
        TrustedCertificateSync sync = syncRecordForUpdate();
        sync.setLastError(error);
        trustedCertificateSyncRepository.save(sync);
    }

    /**
     * Marks every row with the platform purpose as of unknown state, leaving pending removals and rows found missing
     * alone: an outage must not be read as the platform having dropped or applied anything, nor hide a certificate the
     * last comparison found gone.
     */
    @Transactional
    public void recordUnreachable(String message) {
        trustedCertificateRepository
                .updateUnreachable(TrustedCertificatePlatformState.UNKNOWN, TrustedCertificatePlatformState.MISSING,
                        message);
    }

    /** Records a platform deployment Core's apply started; it runs until the platform's apply status says otherwise. */
    @Transactional
    public void recordApplyStarted(long deploymentId, OffsetDateTime startedAt) {
        TrustedCertificateSync sync = syncRecordForUpdate();
        sync.setLastApplyDeploymentId(deploymentId);
        sync.setLastApplyState(TrustedCertificateApplyState.IN_PROGRESS);
        sync.setLastApplyStartedAt(startedAt);
        sync.setLastApplyFinishedAt(null);
        trustedCertificateSyncRepository.save(sync);
    }

    /**
     * Records the platform's apply status, read before this call. A deployment older than the one recorded is ignored,
     * so a status read before an apply started never replaces it.
     *
     * @return whether this call recorded the deployment as failed for the first time, which the row lock makes true on
     * one node only
     */
    @Transactional
    public boolean recordLastApply(long deploymentId, TrustedCertificateApplyState state, OffsetDateTime startedAt,
            OffsetDateTime finishedAt) {
        TrustedCertificateSync sync = syncRecordForUpdate();
        Long recorded = sync.getLastApplyDeploymentId();
        if (recorded != null && deploymentId < recorded) {
            return false;
        }
        boolean failedBefore = recorded != null && recorded == deploymentId
                && sync.getLastApplyState() == TrustedCertificateApplyState.FAILED;
        sync.setLastApplyDeploymentId(deploymentId);
        sync.setLastApplyState(state);
        sync.setLastApplyStartedAt(startedAt);
        sync.setLastApplyFinishedAt(finishedAt);
        trustedCertificateSyncRepository.save(sync);
        return state == TrustedCertificateApplyState.FAILED && !failedBefore;
    }

    private TrustedCertificateSync syncRecordForUpdate() {
        return trustedCertificateSyncRepository
                .findByUuidForUpdate(TrustedCertificateSync.SINGLETON_UUID)
                .orElseGet(this::syncRecord);
    }

    /** The migration inserts the single row; a schema built from the entities has none, so a missing row is created. */
    private TrustedCertificateSync syncRecord() {
        return trustedCertificateSyncRepository.findById(TrustedCertificateSync.SINGLETON_UUID).orElseGet(() -> {
            TrustedCertificateSync created = new TrustedCertificateSync();
            created.setUuid(TrustedCertificateSync.SINGLETON_UUID);
            return created;
        });
    }

    /**
     * The trust row under its lock, read again: a copy the caller's transaction loaded before the lock would keep the
     * purposes another transaction changed since, and the lock would protect nothing.
     */
    private Optional<TrustedCertificate> lockedRow(UUID trustUuid) {
        Optional<TrustedCertificate> row = trustedCertificateRepository.findByUuidForUpdate(trustUuid);
        row.ifPresent(entityManager::refresh);
        return row;
    }

    /**
     * Sets {@code trusted_ca} on a CA or self-signed certificate and, when the flag changes, queues the revalidation of
     * its subtree. The certificate is read again after the update, which clears the persistence context, so the
     * revalidation sees it attached to this transaction.
     */
    private void writeTrustedCa(UUID certificateUuid, boolean trusted) {
        // a certificate the caller's transaction loaded earlier may carry a flag another transaction changed since
        Boolean current = x509CertificateRepository.findTrustedCaByUuid(certificateUuid);
        if (current == null || current == trusted) {
            return;
        }
        x509CertificateRepository.updateTrustedCa(certificateUuid, trusted);
        X509CertificateEntity updated = x509CertificateRepository.findByUuid(certificateUuid).orElseThrow();
        subtreeRevalidation.publishFor(updated);
    }
}
