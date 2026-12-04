package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.model.trust.TrustRow;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateReconcileApplierTest {

    @Mock
    private ClusterOperationSynchronizer clusterSynchronizer;
    @Mock
    private TrustedCertificateRepository trustedCertificateRepository;
    @Mock
    private TrustedCertificateWriter writer;
    @Mock
    private TrustedCertificateImporter importer;
    @InjectMocks
    private TrustedCertificateReconcileApplier applier;

    @BeforeEach
    void holdTheLock() {
        when(clusterSynchronizer.tryLock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE))
                .thenReturn(true);
    }

    @Test
    void countsOnlyTheRowsItChanged_whenAnOperationChangedTheRowsMeanwhile() {
        // given — one row the platform still lists, one it dropped, one removal it finished; an operation changed
        // each of them after the comparison read them
        TrustRow listed = new TrustRow(UUID.randomUUID(), "aa11", false, true, false, "p1");
        TrustRow dropped = new TrustRow(UUID.randomUUID(), "bb22", false, true, false, "p2");
        TrustRow removed = new TrustRow(UUID.randomUUID(), "cc33", false, false, true, "p3");
        PlatformRecord listedRecord = new PlatformRecord("p1", "aa11", null, TrustedCertificatePlatformState.APPLIED,
                null);
        when(trustedCertificateRepository.findPlatformRows()).thenReturn(List.of(listed, dropped, removed));
        when(writer.recordObservedIfIntentUnchanged(any(), anyBoolean(), anyBoolean(), any(), any(), any()))
                .thenReturn(false);
        when(writer.settleConfirmedRemoval(eq(removed.uuid()))).thenReturn(false);

        // when
        ReconcileOutcome outcome = applier.apply(List.of(listedRecord), OffsetDateTime.now());

        // then
        assertThat(outcome.observed()).isZero();
        assertThat(outcome.missing()).isZero();
        assertThat(outcome.settled()).isZero();
    }
}
