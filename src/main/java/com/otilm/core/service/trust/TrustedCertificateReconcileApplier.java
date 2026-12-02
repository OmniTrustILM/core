package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Applies a comparison with the platform on one node at a time. Core's rows are read under the cluster lock, after the
 * platform's records were; every write re-checks its row, so an operation that changed a row in the meantime keeps its
 * change. Each import runs in a transaction of its own, so a certificate that cannot be stored fails alone and the
 * comparison still completes; such a certificate, and one Core cannot read, leaves the sync record's error set.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TrustedCertificateReconcileApplier {

    static final String SOME_NOT_IMPORTED = "Some platform certificates could not be imported";

    private final ClusterOperationSynchronizer clusterSynchronizer;
    private final TrustedCertificateRepository trustedCertificateRepository;
    private final TrustedCertificateWriter writer;
    private final TrustedCertificateImporter importer;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public ReconcileOutcome apply(List<PlatformRecord> platformRecords, OffsetDateTime now) {
        if (!clusterSynchronizer.tryLock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE)) {
            return ReconcileOutcome.lockedElsewhere();
        }
        ReconciliationPlan plan = ReconciliationPlan
                .compute(trustedCertificateRepository.findPlatformRows(), platformRecords);

        int imported = 0;
        int unimported = plan.unreadable().size();
        for (PlatformRecord platformRecord : plan.toImport()) {
            try {
                if (importer.importRecord(platformRecord, now)) {
                    imported++;
                }
            } catch (RuntimeException e) {
                log.warn("Could not import platform trusted certificate {}", platformRecord.uuid(), e);
                unimported++;
            }
        }
        plan
                .toCorrectPlatformUuid()
                .forEach(correction -> writer
                        .recordPlatformUuidIfUnchanged(correction.trustUuid(), correction.seen(),
                                correction.platformUuid()));
        plan
                .toObserve()
                .forEach((trustUuid, platformRecord) -> writer
                        .recordObservedIfIntentUnchanged(trustUuid, true, false, platformRecord.state(),
                                PlatformStateMessages.observed(platformRecord), now));
        plan
                .toMarkMissing()
                .forEach(trustUuid -> writer
                        .recordObservedIfIntentUnchanged(trustUuid, true, false,
                                TrustedCertificatePlatformState.MISSING, PlatformStateMessages.REMOVED_ON_PLATFORM,
                                now));
        plan.toMarkRemoving().forEach(trustUuid -> writer.recordRemovingUnlessRemovalFailed(trustUuid, now));
        plan
                .toMarkRemovalFailed()
                .forEach(trustUuid -> writer
                        .recordObservedIfIntentUnchanged(trustUuid, false, true,
                                TrustedCertificatePlatformState.REMOVAL_FAILED, PlatformStateMessages.REMOVAL_FAILED,
                                now));
        Stream.concat(plan.toDelete().stream(), plan.toClearRemoval().stream()).forEach(writer::settleConfirmedRemoval);
        writer.recordSyncSucceeded(now);
        if (unimported > 0) {
            writer.recordSyncFailed(SOME_NOT_IMPORTED);
        }

        int settled = plan.toDelete().size() + plan.toClearRemoval().size();
        return ReconcileOutcome.reconciled(imported, plan.toObserve().size(), plan.toMarkMissing().size(), settled);
    }
}
