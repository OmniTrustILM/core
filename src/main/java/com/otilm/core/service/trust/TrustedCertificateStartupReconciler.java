package com.otilm.core.service.trust;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * Compares the trusted certificates with the platform once Core is up, so an upgrade imports the platform's trust
 * without waiting for the hourly job. Best effort and off the main thread: it neither fails nor delays startup.
 * {@code provisioning.trusted-certificates.reconcile-on-startup} turns it off, as the tests do.
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "provisioning.trusted-certificates.reconcile-on-startup", havingValue = "true",
        matchIfMissing = true)
public class TrustedCertificateStartupReconciler {

    private final TrustedCertificateReconciler reconciler;

    @Async
    @EventListener(ApplicationReadyEvent.class)
    public void reconcileAtStartup() {
        try {
            ReconcileOutcome outcome = reconciler.reconcile();
            log.info("Compared trusted certificates with the platform at startup: {}", outcome.summary());
        } catch (RuntimeException e) {
            log.warn("Could not compare trusted certificates with the platform at startup", e);
        }
    }
}
