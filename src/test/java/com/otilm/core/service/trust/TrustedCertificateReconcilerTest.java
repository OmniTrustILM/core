package com.otilm.core.service.trust;

import com.otilm.core.service.writer.TrustedCertificateWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateReconcilerTest {

    @Mock
    private PlatformTrustManager platformTrustManager;
    @Mock
    private TrustedCertificateReconcileApplier applier;
    @Mock
    private TrustedCertificateWriter writer;
    @Mock
    private TrustedCertificateDeploymentTracker deploymentTracker;

    @InjectMocks
    private TrustedCertificateReconciler reconciler;

    @Test
    void comparesNothing_whenPlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);

        // when
        ReconcileOutcome outcome = reconciler.reconcile();

        // then
        assertThat(outcome.status()).isEqualTo(ReconcileOutcome.Status.NOT_MANAGED);
        verify(platformTrustManager, never()).list();
        verifyNoInteractions(applier, writer, deploymentTracker);
    }
}
