package com.otilm.core.service.trust;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.model.trust.BundleSyncRow;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Syncs the deployment bundle into the trusted certificate rows where the deployment configuration sets platform trust:
 * a bundle certificate is trusted for the platform, linked to the inventory or imported into it the way discovery
 * imports, and a certificate that left the bundle loses the platform purpose. Validation trust is never touched, so
 * nothing is revalidated, and the trust rules for adding a certificate do not apply: the bundle is what the deployment
 * already trusts.
 *
 * <p>
 * Core instances starting together take turns on the cluster lock the comparison with the platform uses, waiting for it
 * rather than skipping, so the later ones find nothing left to change. One transaction holds the lock and nothing else;
 * each certificate changes in a short transaction of its own, since an import commits on its own and a lock-holding
 * transaction with row locks would wait on it until its timeout. A run that fails midway keeps what it committed, and
 * the next start completes it.
 *
 * <p>
 * It reads its input from {@link PlatformTrustManager#bundle()} and leaves alone every row whose platform trust
 * {@link PlatformTrustManager#isPlatformTrustFromDeployment} does not attribute to the deployment. Besides the lock, it
 * shares only the sync record and the writer's plain row insert with the comparison with the platform.
 */
@Slf4j
@Component
public class DeploymentBundleSync {

    /**
     * Longer than the default transaction timeout, so an instance waiting behind a slow first sync does not give up.
     */
    public static final int LOCK_TIMEOUT_SECONDS = 600;

    static final String SOME_NOT_SYNCED = "Some certificates of the deployment configuration could not be synced";
    static final String SYNC_FAILED = "Syncing the trusted certificates of the deployment configuration failed";
    static final String TRUSTED_BY_DEPLOYMENT = "Trusted for the platform by the deployment configuration";
    static final String PLATFORM_SET_BY_DEPLOYMENT = "Platform purpose set by the deployment configuration";
    static final String PLATFORM_DROPPED_FROM_DEPLOYMENT = "Platform purpose dropped: the certificate left the "
            + "deployment configuration";
    static final String TRUST_REMOVED_FROM_DEPLOYMENT = "Trust removed: the certificate left the deployment "
            + "configuration";

    private final PlatformTrustManager platformTrustManager;
    private final ClusterOperationSynchronizer clusterSynchronizer;
    private final TrustedCertificateRepository trustedCertificateRepository;
    private final TrustedCertificateWriter writer;
    private final CertificateInternalService certificateInternalService;
    private final TrustedCertificateAuditor auditor;
    private final TransactionTemplate lockTransaction;
    private final TransactionTemplate stepTransaction;
    private final TransactionTemplate readTransaction;

    @Autowired
    public DeploymentBundleSync(PlatformTrustManager platformTrustManager,
            ClusterOperationSynchronizer clusterSynchronizer, TrustedCertificateRepository trustedCertificateRepository,
            TrustedCertificateWriter writer, CertificateInternalService certificateInternalService,
            TrustedCertificateAuditor auditor, PlatformTransactionManager transactionManager) {
        this(platformTrustManager, clusterSynchronizer, trustedCertificateRepository, writer,
                certificateInternalService, auditor, transactionManager, LOCK_TIMEOUT_SECONDS);
    }

    /**
     * @param lockTimeoutSeconds how long this instance waits for another one's sync before it gives up
     */
    public DeploymentBundleSync(PlatformTrustManager platformTrustManager,
            ClusterOperationSynchronizer clusterSynchronizer, TrustedCertificateRepository trustedCertificateRepository,
            TrustedCertificateWriter writer, CertificateInternalService certificateInternalService,
            TrustedCertificateAuditor auditor, PlatformTransactionManager transactionManager, int lockTimeoutSeconds) {
        this.platformTrustManager = platformTrustManager;
        this.clusterSynchronizer = clusterSynchronizer;
        this.trustedCertificateRepository = trustedCertificateRepository;
        this.writer = writer;
        this.certificateInternalService = certificateInternalService;
        this.auditor = auditor;
        this.lockTransaction = new TransactionTemplate(transactionManager);
        this.lockTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.lockTransaction.setTimeout(lockTimeoutSeconds);
        this.stepTransaction = new TransactionTemplate(transactionManager);
        this.stepTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.readTransaction = new TransactionTemplate(transactionManager);
        this.readTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.readTransaction.setReadOnly(true);
    }

    /**
     * Syncs the bundle once. Its outcome goes to the sync record the platform read reports, except when this instance
     * does not get the lock, usually because another one held it too long and records its own outcome.
     */
    public BundleSyncOutcome sync() {
        if (platformTrustManager.isManaged()) {
            return BundleSyncOutcome.of(BundleSyncOutcome.Status.NOT_APPLICABLE);
        }
        try {
            List<BundleCertificate> bundle = platformTrustManager.bundle();
            return lockTransaction.execute(status -> {
                if (!waitForTheLock()) {
                    status.setRollbackOnly();
                    return BundleSyncOutcome.of(BundleSyncOutcome.Status.LOCK_NOT_ACQUIRED);
                }
                try {
                    return syncUnderLock(bundle);
                } catch (RuntimeException e) {
                    // recorded under the lock, so an instance waiting for it records its own outcome after this one
                    log.warn("Could not sync the trusted certificates of the deployment configuration", e);
                    stepTransaction.executeWithoutResult(failed -> recordFailure());
                    return BundleSyncOutcome.of(BundleSyncOutcome.Status.FAILED);
                }
            });
        } catch (RuntimeException e) {
            log.warn("Could not sync the trusted certificates of the deployment configuration", e);
            recordFailure();
            return BundleSyncOutcome.of(BundleSyncOutcome.Status.FAILED);
        }
    }

    private boolean waitForTheLock() {
        try {
            clusterSynchronizer.lock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE);
            return true;
        } catch (RuntimeException e) {
            log
                    .warn("Did not get the cluster lock for syncing the trusted certificates of the deployment "
                            + "configuration, usually because another Core instance held it longer than this one "
                            + "waits; this one syncs at its next start", e);
            return false;
        }
    }

    private BundleSyncOutcome syncUnderLock(List<BundleCertificate> bundle) {
        Map<String, BundleCertificate> byFingerprint = new LinkedHashMap<>();
        bundle.forEach(certificate -> byFingerprint.putIfAbsent(certificate.fingerprint(), certificate));
        SyncInput input = readTransaction.execute(status -> readRows());
        byFingerprint.keySet().removeAll(input.platformTrustedElsewhere());
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(byFingerprint.keySet(), input.rows());
        Map<UUID, String> fingerprintByRow = new HashMap<>();
        input.rows().forEach(row -> fingerprintByRow.put(row.uuid(), row.fingerprint()));

        Tally tally = new Tally();
        comparison
                .toImport()
                .forEach(fingerprint -> tally
                        .count(inItsOwnTransaction(fingerprint,
                                () -> importCertificate(byFingerprint.get(fingerprint)))));
        comparison
                .toAddPlatform()
                .forEach(trustUuid -> tally
                        .count(inItsOwnTransaction(trustUuid, () -> addPlatformTrust(trustUuid,
                                byFingerprint.get(fingerprintByRow.get(trustUuid))))));
        comparison
                .toDropPlatform()
                .forEach(trustUuid -> tally.count(inItsOwnTransaction(trustUuid, () -> dropPlatformTrust(trustUuid))));

        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        stepTransaction.executeWithoutResult(status -> {
            if (tally.failed == 0) {
                writer.recordSyncSucceeded(now);
            } else {
                writer.recordSyncFailed(SOME_NOT_SYNCED);
            }
        });
        return tally.toOutcome();
    }

    /**
     * The rows the deployment sets platform trust on, and the fingerprints of the others, whose certificates the sync
     * leaves alone even when the bundle carries them.
     */
    private SyncInput readRows() {
        List<BundleSyncRow> rows = new ArrayList<>();
        Set<String> platformTrustedElsewhere = new HashSet<>();
        for (TrustedCertificate row : trustedCertificateRepository.findAllWithCertificateBy()) {
            String fingerprint = row.getCertificate().getFingerprint();
            if (platformTrustManager.isPlatformTrustFromDeployment(row)) {
                rows
                        .add(new BundleSyncRow(row.getUuid(), fingerprint, row.isPlatform(),
                                row.isPlatformRemovalPending(), row.getPlatformUuid(), row.getPlatformState()));
            } else {
                platformTrustedElsewhere.add(fingerprint);
            }
        }
        return new SyncInput(rows, platformTrustedElsewhere);
    }

    private Change inItsOwnTransaction(Object subject, Supplier<Change> step) {
        try {
            return stepTransaction.execute(status -> step.get());
        } catch (RuntimeException e) {
            log.warn("Could not sync trusted certificate {} of the deployment configuration", subject, e);
            return Change.FAILED;
        }
    }

    /**
     * Trusts a bundle certificate for the platform: the inventory certificate with its fingerprint is linked, archived
     * included, or the certificate is stored the way discovery stores one, without upload triggers, owner, compliance
     * check or key upload. A row created since the rows were read gains the platform purpose instead.
     */
    private Change importCertificate(BundleCertificate bundleCertificate) {
        Certificate certificate;
        try {
            certificate = certificateInternalService
                    .createDiscoveredCertificateAtomic(bundleCertificate.certificate())
                    .certificate();
        } catch (NoSuchAlgorithmException | CertificateEncodingException | NotFoundException e) {
            // thrown, so the content stored for it rolls back and the run reports the failure
            throw new IllegalStateException("Could not store deployment certificate " + bundleCertificate.fingerprint(),
                    e);
        }
        Optional<TrustedCertificate> existing = trustedCertificateRepository
                .findByCertificateUuidForUpdate(certificate.getUuid());
        if (existing.isPresent()) {
            return addPlatformTrust(existing.get().getUuid(), bundleCertificate);
        }
        UUID trustUuid = writer.insert(X509CertificateEntity.from(certificate), false, true, null).getUuid();
        auditor.recordImportAfterCommit(Operation.CREATE, trustUuid, TRUSTED_BY_DEPLOYMENT);
        return Change.IMPORTED;
    }

    /**
     * Gives a row the platform purpose. A row removed since the rows were read, by a Remove of its validation trust, is
     * trusted again from its bundle certificate, so that certificate is not left untrusted until the next start.
     */
    private Change addPlatformTrust(UUID trustUuid, BundleCertificate bundleCertificate) {
        return switch (writer.addDeploymentPlatformTrust(trustUuid)) {
            case MISSING -> importCertificate(bundleCertificate);
            case UPDATED -> {
                auditor.recordImportAfterCommit(Operation.UPDATE, trustUuid, PLATFORM_SET_BY_DEPLOYMENT);
                yield Change.UPDATED;
            }
            case UNCHANGED, DELETED -> Change.NONE;
        };
    }

    private Change dropPlatformTrust(UUID trustUuid) {
        return switch (writer.dropDeploymentPlatformTrust(trustUuid)) {
            case UNCHANGED, MISSING -> Change.NONE;
            case UPDATED -> {
                auditor.recordImportAfterCommit(Operation.UPDATE, trustUuid, PLATFORM_DROPPED_FROM_DEPLOYMENT);
                yield Change.UPDATED;
            }
            case DELETED -> {
                auditor.recordImportAfterCommit(Operation.DELETE, trustUuid, TRUST_REMOVED_FROM_DEPLOYMENT);
                yield Change.DELETED;
            }
        };
    }

    /** Records a run that failed as a whole; best effort, since what failed it may fail this too. */
    private void recordFailure() {
        try {
            writer.recordSyncFailed(SYNC_FAILED);
        } catch (RuntimeException e) {
            log.warn("Could not record the failed sync of the deployment configuration", e);
        }
    }

    private record SyncInput(List<BundleSyncRow> rows, Set<String> platformTrustedElsewhere) {
    }

    private enum Change {
        NONE,
        IMPORTED,
        UPDATED,
        DELETED,
        FAILED
    }

    private static final class Tally {

        private int imported;
        private int updated;
        private int deleted;
        private int failed;

        private void count(Change change) {
            switch (change) {
                case IMPORTED -> imported++;
                case UPDATED -> updated++;
                case DELETED -> deleted++;
                case FAILED -> failed++;
                case NONE -> {
                    // an unchanged row writes nothing and counts for nothing
                }
            }
        }

        private BundleSyncOutcome toOutcome() {
            BundleSyncOutcome.Status status = failed == 0
                    ? BundleSyncOutcome.Status.SYNCED
                    : BundleSyncOutcome.Status.PARTLY_FAILED;
            return new BundleSyncOutcome(status, imported, updated, deleted, failed);
        }
    }
}
