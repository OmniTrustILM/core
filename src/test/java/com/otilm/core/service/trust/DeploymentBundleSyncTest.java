package com.otilm.core.service.trust;

import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.events.handlers.discovery.DiscoveredCertificateImport;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.service.writer.TrustedCertificateWriter.DeploymentTrustChange;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DeploymentBundleSyncTest {

    @Mock
    private PlatformTrustManager platformTrustManager;
    @Mock
    private ClusterOperationSynchronizer clusterSynchronizer;
    @Mock
    private TrustedCertificateRepository trustedCertificateRepository;
    @Mock
    private TrustedCertificateWriter writer;
    @Mock
    private CertificateInternalService certificateInternalService;
    @Mock
    private TrustedCertificateAuditor auditor;
    @Mock
    private PlatformTransactionManager transactionManager;

    private DeploymentBundleSync sync;

    @BeforeEach
    void createSync() {
        lenient()
                .when(transactionManager.getTransaction(any()))
                .thenAnswer(invocation -> new SimpleTransactionStatus());
        sync = new DeploymentBundleSync(platformTrustManager, clusterSynchronizer, trustedCertificateRepository, writer,
                certificateInternalService, auditor, transactionManager);
    }

    @Test
    void returnsNotApplicable_whenPlatformTrustIsManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(true);

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome.status()).isEqualTo(BundleSyncOutcome.Status.NOT_APPLICABLE);
        verifyNoInteractions(clusterSynchronizer, writer, transactionManager);
    }

    @Test
    void appliesEachKindOfChange_whenTheBundleDiffersFromTheRows() throws Exception {
        // given
        X509CertificateEntity newToTrust = buildCertificateWithFingerprint("aa01");
        TrustedCertificate validationOnly = createTrustRow("bb02", true, false);
        TrustedCertificate leftTheBundle = createTrustRow("cc03", false, true);
        stubDeploymentBundle(List.of(createBundleEntry("aa01"), createBundleEntry("bb02")), validationOnly,
                leftTheBundle);
        when(certificateInternalService.createDiscoveredCertificateAtomic(any()))
                .thenReturn(new DiscoveredCertificateImport(newToTrust));
        TrustedCertificate inserted = createTrustRow("aa01", false, true);
        when(writer.insert(newToTrust, false, true, null)).thenReturn(inserted);
        when(writer.addDeploymentPlatformTrust(validationOnly.getUuid())).thenReturn(DeploymentTrustChange.UPDATED);
        when(writer.dropDeploymentPlatformTrust(leftTheBundle.getUuid())).thenReturn(DeploymentTrustChange.DELETED);

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 1, 1, 1, 0));
        verify(clusterSynchronizer).lock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE);
        verify(auditor)
                .recordImportAfterCommit(Operation.CREATE, inserted.getUuid(),
                        DeploymentBundleSync.TRUSTED_BY_DEPLOYMENT);
        verify(auditor)
                .recordImportAfterCommit(Operation.UPDATE, validationOnly.getUuid(),
                        DeploymentBundleSync.PLATFORM_SET_BY_DEPLOYMENT);
        verify(auditor)
                .recordImportAfterCommit(Operation.DELETE, leftTheBundle.getUuid(),
                        DeploymentBundleSync.TRUST_REMOVED_FROM_DEPLOYMENT);
        verify(writer).recordSyncSucceeded(any());
    }

    @Test
    void addsThePlatformPurposeToTheRow_whenARowAppearedSinceTheRowsWereRead() throws Exception {
        // given
        X509CertificateEntity trustedMeanwhile = buildCertificateWithFingerprint("aa01");
        stubDeploymentBundle(List.of(createBundleEntry("aa01")));
        when(certificateInternalService.createDiscoveredCertificateAtomic(any()))
                .thenReturn(new DiscoveredCertificateImport(trustedMeanwhile));
        TrustedCertificate addedMeanwhile = createTrustRow("aa01", true, false);
        when(trustedCertificateRepository.findByCertificateUuidForUpdate(trustedMeanwhile.getUuid()))
                .thenReturn(Optional.of(addedMeanwhile));
        when(writer.addDeploymentPlatformTrust(addedMeanwhile.getUuid())).thenReturn(DeploymentTrustChange.UPDATED);

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome.updated()).isEqualTo(1);
        verify(writer, never()).insert(any(), anyBoolean(), anyBoolean(), any());
    }

    @Test
    void trustsTheCertificateAgain_whenARemoveDeletedItsRowAfterTheRowsWereRead() throws Exception {
        // given — the row was read with validation only, then a Remove deleted it before the sync locked it
        TrustedCertificate removedMeanwhile = createTrustRow("aa01", true, false);
        stubDeploymentBundle(List.of(createBundleEntry("aa01")), removedMeanwhile);
        when(writer.addDeploymentPlatformTrust(removedMeanwhile.getUuid())).thenReturn(DeploymentTrustChange.MISSING);
        X509CertificateEntity inventoryCertificate = buildCertificateWithFingerprint("aa01");
        when(certificateInternalService.createDiscoveredCertificateAtomic(any()))
                .thenReturn(new DiscoveredCertificateImport(inventoryCertificate));
        when(writer.insert(inventoryCertificate, false, true, null)).thenReturn(createTrustRow("aa01", false, true));

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 1, 0, 0, 0));
    }

    @Test
    void recordsTheFailureUnderTheLock_whenTheRunFailsAfterTakingIt() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);
        when(platformTrustManager.bundle()).thenReturn(List.of());
        when(trustedCertificateRepository.findAllWithCertificateBy())
                .thenThrow(new IllegalStateException("database unavailable"));

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome.status()).isEqualTo(BundleSyncOutcome.Status.FAILED);
        InOrder underTheLock = inOrder(writer, transactionManager);
        underTheLock.verify(writer).recordSyncFailed(DeploymentBundleSync.SYNC_FAILED);
        underTheLock.verify(transactionManager, times(2)).commit(any());
    }

    @Test
    void goesOnAndRecordsTheFailure_whenOneImportFails() throws Exception {
        // given
        BundleCertificate unstorable = createBundleEntry("aa01");
        BundleCertificate storable = createBundleEntry("bb02");
        X509CertificateEntity stored = buildCertificateWithFingerprint("bb02");
        stubDeploymentBundle(List.of(unstorable, storable));
        when(certificateInternalService.createDiscoveredCertificateAtomic(unstorable.certificate()))
                .thenThrow(new NoSuchAlgorithmException("unknown key algorithm"));
        when(certificateInternalService.createDiscoveredCertificateAtomic(storable.certificate()))
                .thenReturn(new DiscoveredCertificateImport(stored));
        when(writer.insert(stored, false, true, null)).thenReturn(createTrustRow("bb02", false, true));

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.PARTLY_FAILED, 1, 0, 0, 1));
        verify(writer).recordSyncFailed(DeploymentBundleSync.SOME_NOT_SYNCED);
        verify(writer, never()).recordSyncSucceeded(any());
    }

    @Test
    void writesNothing_whenTheRowsMatchTheBundle() {
        // given
        TrustedCertificate alreadyFromTheDeployment = createTrustRow("aa01", true, true);
        stubDeploymentBundle(List.of(createBundleEntry("aa01")), alreadyFromTheDeployment);

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 0, 0, 0, 0));
        verify(writer, never()).addDeploymentPlatformTrust(any());
        verify(writer, never()).dropDeploymentPlatformTrust(any());
        verifyNoInteractions(auditor);
        verify(writer).recordSyncSucceeded(any());
    }

    @Test
    void leavesTheCertificateAlone_whenItsPlatformTrustIsNotFromTheDeployment() {
        // given
        TrustedCertificate managedElsewhere = createTrustRow("aa01", false, true);
        when(platformTrustManager.isManaged()).thenReturn(false);
        when(platformTrustManager.bundle()).thenReturn(List.of(createBundleEntry("aa01")));
        when(trustedCertificateRepository.findAllWithCertificateBy()).thenReturn(List.of(managedElsewhere));
        when(platformTrustManager.isPlatformTrustFromDeployment(managedElsewhere)).thenReturn(false);

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 0, 0, 0, 0));
        verifyNoInteractions(certificateInternalService, auditor);
    }

    @Test
    void returnsLockNotAcquiredAndRecordsNothing_whenTheLockWaitTimesOut() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);
        doThrow(new QueryTimeoutException("canceling statement due to statement timeout"))
                .when(clusterSynchronizer)
                .lock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE);

        // when
        BundleSyncOutcome outcome = sync.sync();

        // then
        assertThat(outcome.status()).isEqualTo(BundleSyncOutcome.Status.LOCK_NOT_ACQUIRED);
        verifyNoInteractions(writer, trustedCertificateRepository);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void stubDeploymentBundle(List<BundleCertificate> bundle, TrustedCertificate... rows) {
        when(platformTrustManager.isManaged()).thenReturn(false);
        when(platformTrustManager.bundle()).thenReturn(bundle);
        when(trustedCertificateRepository.findAllWithCertificateBy()).thenReturn(List.of(rows));
        lenient().when(platformTrustManager.isPlatformTrustFromDeployment(any())).thenReturn(true);
    }

    private static BundleCertificate createBundleEntry(String fingerprint) {
        return new BundleCertificate(fingerprint, mock(X509Certificate.class));
    }

    private static X509CertificateEntity buildCertificateWithFingerprint(String fingerprint) {
        return aCertificate().withUuid(UUID.randomUUID()).withFingerprint(fingerprint).build();
    }

    private static TrustedCertificate createTrustRow(String fingerprint, boolean validation, boolean platform) {
        X509CertificateEntity certificate = buildCertificateWithFingerprint(fingerprint);
        TrustedCertificate row = new TrustedCertificate();
        row.setUuid(UUID.randomUUID());
        row.setCertificateUuid(certificate.getUuid());
        row.setCertificate(certificate);
        row.setValidation(validation);
        row.setPlatform(platform);
        return row;
    }
}
