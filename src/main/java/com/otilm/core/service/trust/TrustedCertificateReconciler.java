package com.otilm.core.service.trust;

import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Compares the trusted certificates with what the platform holds and stores what it observes. Core owns intent: no
 * observation adds or drops a purpose, except that a certificate the platform trusts and Core does not is imported as
 * platform trust.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TrustedCertificateReconciler {

    private final PlatformTrustManager platformTrustManager;
    private final TrustedCertificateReconcileApplier applier;
    private final TrustedCertificateWriter writer;
    private final TrustedCertificateDeploymentTracker deploymentTracker;

    /**
     * Reads the platform outside any transaction, then applies the comparison under the cluster lock. When the platform
     * cannot be read, the rows with the platform purpose show an unknown state and the sync record keeps the error;
     * pending removals stay as they are. A platform that can be read also refreshes the last deployment.
     */
    @OutsideTransaction
    public ReconcileOutcome reconcile() {
        if (!platformTrustManager.isManaged()) {
            return ReconcileOutcome.notManaged();
        }
        List<PlatformRecord> platformRecords;
        try {
            platformRecords = platformTrustManager.list();
        } catch (ProvisioningException e) {
            log.warn("Could not read platform trust; the trusted certificates show an unknown platform state", e);
            writer.recordUnreachable(PlatformStateMessages.UNREACHABLE);
            writer.recordSyncFailed(PlatformStateMessages.UNREACHABLE);
            return ReconcileOutcome.platformUnreachable();
        }
        deploymentTracker.refresh();
        return applier.apply(platformRecords, OffsetDateTime.now(ZoneOffset.UTC));
    }
}
