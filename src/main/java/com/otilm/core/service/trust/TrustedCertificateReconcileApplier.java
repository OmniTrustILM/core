package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.cluster.ClusterOperation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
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
        if (!clusterSynchronizer.tryLock(ClusterOperation.TRUSTED_CERTIFICATE_RECONCILE)) {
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
        int observed = 0;
        for (Map.Entry<UUID, PlatformRecord> observation : plan.toObserve().entrySet()) {
            PlatformRecord platformRecord = observation.getValue();
            if (writer
                    .recordObservedIfIntentUnchanged(observation.getKey(), true, false, platformRecord.state(),
                            PlatformStateMessages.observed(platformRecord), now)) {
                observed++;
            }
        }
        int missing = 0;
        for (UUID trustUuid : plan.toMarkMissing()) {
            if (writer
                    .recordObservedIfIntentUnchanged(trustUuid, true, false, TrustedCertificatePlatformState.MISSING,
                            PlatformStateMessages.REMOVED_ON_PLATFORM, now)) {
                missing++;
            }
        }
        plan.toMarkRemoving().forEach(trustUuid -> writer.recordRemovingUnlessRemovalFailed(trustUuid, now));
        plan
                .toMarkRemovalFailed()
                .forEach(trustUuid -> writer
                        .recordObservedIfIntentUnchanged(trustUuid, false, true,
                                TrustedCertificatePlatformState.REMOVAL_FAILED, PlatformStateMessages.REMOVAL_FAILED,
                                now));
        int settled = (int) Stream
                .concat(plan.toDelete().stream(), plan.toClearRemoval().stream())
                .filter(writer::settleConfirmedRemoval)
                .count();
        writer.recordSyncSucceeded(now);
        if (unimported > 0) {
            writer.recordSyncFailed(SOME_NOT_IMPORTED);
        }

        return ReconcileOutcome.reconciled(imported, observed, missing, settled);
    }
}
