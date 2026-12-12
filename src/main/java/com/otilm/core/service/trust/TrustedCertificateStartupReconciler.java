package com.otilm.core.service.trust;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * Brings the trusted certificates in step with platform trust once Core is up: where ILM manages platform trust, it
 * compares them with the platform, so an upgrade imports the platform's trust without waiting for the hourly job;
 * elsewhere it syncs the deployment bundle, which cannot change before the next start. Best effort and off the main
 * thread: it neither fails nor delays startup. {@code provisioning.trusted-certificates.reconcile-on-startup} turns it
 * off, as the tests do.
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "provisioning.trusted-certificates.reconcile-on-startup", havingValue = "true",
        matchIfMissing = true)
public class TrustedCertificateStartupReconciler {

    private final PlatformTrustManager platformTrustManager;
    private final TrustedCertificateReconciler reconciler;
    private final DeploymentBundleSync bundleSync;

    @Async
    @EventListener(ApplicationReadyEvent.class)
    public void reconcileAtStartup() {
        if (!platformTrustManager.isManaged()) {
            BundleSyncOutcome outcome = bundleSync.sync();
            log
                    .info("Synced the trusted certificates of the deployment configuration at startup: {}",
                            outcome.summary());
            return;
        }
        try {
            ReconcileOutcome outcome = reconciler.reconcile();
            log.info("Compared trusted certificates with the platform at startup: {}", outcome.summary());
        } catch (RuntimeException e) {
            log.warn("Could not compare trusted certificates with the platform at startup", e);
        }
    }
}
