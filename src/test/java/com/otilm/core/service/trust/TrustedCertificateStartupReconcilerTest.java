package com.otilm.core.service.trust;

import java.util.ArrayList;
import java.util.List;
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
    void comparesAtStartup_whenThePropertyIsAbsent() {
        // given — no reconcile-on-startup property
        List<String> startupBeans = new ArrayList<>();

        // when
        createStartupContext()
                .run(context -> startupBeans
                        .addAll(List.of(context.getBeanNamesForType(TrustedCertificateStartupReconciler.class))));

        // then
        assertThat(startupBeans).hasSize(1);
    }

    @Test
    void staysOff_whenTurnedOff() {
        // given
        ApplicationContextRunner turnedOff = createStartupContext()
                .withPropertyValues("provisioning.trusted-certificates.reconcile-on-startup=false");
        List<String> startupBeans = new ArrayList<>();

        // when
        turnedOff
                .run(context -> startupBeans
                        .addAll(List.of(context.getBeanNamesForType(TrustedCertificateStartupReconciler.class))));

        // then
        assertThat(startupBeans).isEmpty();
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

    private ApplicationContextRunner createStartupContext() {
        return new ApplicationContextRunner()
                .withBean(TrustedCertificateReconciler.class, () -> reconciler)
                .withUserConfiguration(TrustedCertificateStartupReconciler.class);
    }
}
