package com.otilm.core.service.trust;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateStartupReconcilerTest {

    @Mock
    private TrustedCertificateReconciler reconciler;

    @InjectMocks
    private TrustedCertificateStartupReconciler startupReconciler;

    @Test
    void comparesAtStartup_byDefault() {
        // given — no reconcile-on-startup property

        // when / then
        startupContext().run(context -> assertThat(context).hasSingleBean(TrustedCertificateStartupReconciler.class));
    }

    @Test
    void staysOff_whenTurnedOff() {
        // given
        ApplicationContextRunner turnedOff = startupContext()
                .withPropertyValues("provisioning.trusted-certificates.reconcile-on-startup=false");

        // when / then
        turnedOff.run(context -> assertThat(context).doesNotHaveBean(TrustedCertificateStartupReconciler.class));
    }

    @Test
    void neverFailsStartup_whenTheReconciliationFails() {
        // given
        when(reconciler.reconcile()).thenThrow(new IllegalStateException("database unavailable"));

        // when
        ThrowingCallable onApplicationReady = startupReconciler::reconcileAtStartup;

        // then
        assertThatNoException().isThrownBy(onApplicationReady);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private ApplicationContextRunner startupContext() {
        return new ApplicationContextRunner()
                .withBean(TrustedCertificateReconciler.class, () -> reconciler)
                .withUserConfiguration(TrustedCertificateStartupReconciler.class);
    }
}
