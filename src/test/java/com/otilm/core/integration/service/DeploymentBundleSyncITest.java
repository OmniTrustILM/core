package com.otilm.core.integration.service;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.logging.AuditLoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.ResourceLoggingSettingsDto;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.config.TrustedCertificatesConfig;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.helpers.CertificateUploader;
import com.otilm.core.messaging.model.AuditLogMessage;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.service.trust.BundleSyncOutcome;
import com.otilm.core.service.trust.DeploymentBundlePlatformTrust;
import com.otilm.core.service.trust.DeploymentBundleSync;
import com.otilm.core.service.trust.TrustedCertificateAuditor;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.X509ObjectToString;
import com.otilm.core.util.mockbeans.ProducerMocks;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

/**
 * The sync of the deployment bundle against the database. Every Spring test context manages platform trust, so each
 * test builds the sync over a bundle manager of its own, with the context's beans for everything else; that is also how
 * two Core instances with different bundles are simulated.
 */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class DeploymentBundleSyncITest extends BaseSpringBootTest {

    private static final String TRUSTED_CERTIFICATES_PROPERTY = "trusted.certificates";

    @Autowired
    private ClusterOperationSynchronizer clusterSynchronizer;
    @Autowired
    private TrustedCertificateRepository trustedCertificateRepository;
    @Autowired
    private TrustedCertificateSyncRepository syncRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private X509CertificateRepository x509CertificateRepository;
    @Autowired
    private TrustedCertificateWriter writer;
    @Autowired
    private CertificateInternalService certificateInternalService;
    @Autowired
    private TrustedCertificateAuditor auditor;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private CertificateServiceImpl certificateService;
    @Autowired
    private SettingsCache settingsCache;

    private CertificateUploader certificateUploader;

    @BeforeEach
    void createUploader() {
        certificateUploader = new CertificateUploader(certificateService);
    }

    @AfterEach
    void clearTheBundleProperty() {
        System.clearProperty(TRUSTED_CERTIFICATES_PROPERTY);
    }

    @Test
    void importsEveryBundleCertificateOnce_whenCoreStartsForTheFirstTime() throws Exception {
        // given
        turnOnAuditLogs();
        X509Certificate newToTheInventory = generateRootCa();
        X509Certificate inTheInventory = generateRootCa();
        X509Certificate archived = generateRootCa();
        X509Certificate trustedForValidation = generateRootCa();
        certificateUploader.upload(inTheInventory);
        archive(certificateUploader.upload(archived));
        Certificate validationCa = certificateUploader.upload(trustedForValidation);
        writer.insert(X509CertificateEntity.from(validationCa), true, false, null);

        // when
        BundleSyncOutcome outcome = syncOf(newToTheInventory, inTheInventory, archived, trustedForValidation).sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 3, 1, 0, 0));
        Map<String, TrustedCertificate> rows = readRowsByFingerprint();
        assertThat(rows).hasSize(4);
        assertThat(rows.values()).allSatisfy(row -> {
            assertThat(row.isPlatform()).isTrue();
            assertThat(row.getPlatformState()).isNull();
            assertThat(row.getPlatformUuid()).isNull();
        });
        assertThat(rows.get(computeFingerprint(trustedForValidation)).isValidation()).isTrue();
        assertThat(rows.get(computeFingerprint(newToTheInventory)).isValidation()).isFalse();
        assertThat(certificateRepository.findByFingerprint(computeFingerprint(newToTheInventory))).isPresent();
        assertThat(certificateRepository.findByFingerprint(computeFingerprint(archived)).orElseThrow().isArchived())
                .isTrue();
        TrustedCertificateSync sync = readSyncRecord();
        assertThat(sync.isInitialImportDone()).isTrue();
        assertThat(sync.getLastError()).isNull();
        verify(auditLogsProducer, times(3)).produceMessage(argThat(message -> isTrustAudit(message, Operation.CREATE)));
        verify(auditLogsProducer).produceMessage(argThat(message -> isTrustAudit(message, Operation.UPDATE)));
    }

    @Test
    void writesNothing_whenRestartedWithTheSameBundle() throws Exception {
        // given
        turnOnAuditLogs();
        X509Certificate first = generateRootCa();
        X509Certificate second = generateRootCa();
        syncOf(first, second).sync();
        Map<UUID, OffsetDateTime> updatedAtBefore = readUpdatedAtByRow();
        clearInvocations(auditLogsProducer);

        // when
        BundleSyncOutcome outcome = syncOf(first, second).sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 0, 0, 0, 0));
        assertThat(readUpdatedAtByRow()).isEqualTo(updatedAtBefore);
        verify(auditLogsProducer, never()).produceMessage(any());
    }

    @Test
    void dropsThePlatformPurpose_whenACertificateLeftTheBundle() throws Exception {
        // given
        turnOnAuditLogs();
        X509Certificate alsoTrustedForValidation = generateRootCa();
        X509Certificate platformOnly = generateRootCa();
        Certificate validationCa = certificateUploader.upload(alsoTrustedForValidation);
        writer.insert(X509CertificateEntity.from(validationCa), true, false, null);
        syncOf(alsoTrustedForValidation, platformOnly).sync();
        clearInvocations(auditLogsProducer);

        // when
        BundleSyncOutcome outcome = syncOf().sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 0, 1, 1, 0));
        Map<String, TrustedCertificate> rows = readRowsByFingerprint();
        assertThat(rows).containsOnlyKeys(computeFingerprint(alsoTrustedForValidation));
        TrustedCertificate kept = rows.get(computeFingerprint(alsoTrustedForValidation));
        assertThat(kept.isPlatform()).isFalse();
        assertThat(kept.isValidation()).isTrue();
        assertThat(x509CertificateRepository.findByUuid(validationCa.getUuid()).orElseThrow().getTrustedCa()).isTrue();
        assertThat(certificateRepository.findByFingerprint(computeFingerprint(platformOnly))).isPresent();
        verify(auditLogsProducer).produceMessage(argThat(message -> isTrustAudit(message, Operation.UPDATE)));
        verify(auditLogsProducer).produceMessage(argThat(message -> isTrustAudit(message, Operation.DELETE)));
    }

    @Test
    void trustsEachReadableCertificateOnce_whenTheBundleRepeatsOneAndCarriesAnUnreadableEntry() throws Exception {
        // given
        X509Certificate carriedTwice = generateRootCa();
        String pem = X509ObjectToString.toPem(carriedTwice);
        String unreadable = "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----";
        System.setProperty(TRUSTED_CERTIFICATES_PROPERTY, pem + "\n" + unreadable + "\n" + pem);
        TrustedCertificatesConfig parsed = new TrustedCertificatesConfig();
        parsed.configureGlobalTrustStore();

        // when
        BundleSyncOutcome outcome = syncWith(new DeploymentBundlePlatformTrust(parsed)).sync();

        // then
        assertThat(outcome).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 1, 0, 0, 0));
        assertThat(readRowsByFingerprint()).containsOnlyKeys(computeFingerprint(carriedTwice));
    }

    @Test
    void completesTheRun_whenTheFirstStartFailedMidway() throws Exception {
        // given
        X509Certificate unstorableAtFirst = generateRootCa();
        X509Certificate storable = generateRootCa();
        CertificateInternalService failingOnce = mock(CertificateInternalService.class,
                withSettings().defaultAnswer(delegatesTo(certificateInternalService)));
        doThrow(new NoSuchAlgorithmException("simulated"))
                .when(failingOnce)
                .createDiscoveredCertificateAtomic(unstorableAtFirst);
        BundleSyncOutcome failedRun = syncWith(createBundleManager(unstorableAtFirst, storable), failingOnce,
                DeploymentBundleSync.LOCK_TIMEOUT_SECONDS).sync();
        assertThat(failedRun.status()).isEqualTo(BundleSyncOutcome.Status.PARTLY_FAILED);
        assertThat(readSyncRecord().isInitialImportDone()).isFalse();
        assertThat(readSyncRecord().getLastError()).isNotNull();

        // when
        BundleSyncOutcome nextStart = syncOf(unstorableAtFirst, storable).sync();

        // then
        assertThat(nextStart).isEqualTo(new BundleSyncOutcome(BundleSyncOutcome.Status.SYNCED, 1, 0, 0, 0));
        assertThat(readRowsByFingerprint())
                .containsOnlyKeys(computeFingerprint(unstorableAtFirst), computeFingerprint(storable));
        assertThat(readSyncRecord().isInitialImportDone()).isTrue();
        assertThat(readSyncRecord().getLastError()).isNull();
    }

    @Test
    void importsEachCertificateOnce_whenTwoInstancesSyncTogether() throws Exception {
        // given
        X509Certificate first = generateRootCa();
        X509Certificate second = generateRootCa();
        DeploymentBundleSync oneInstance = syncOf(first, second);
        DeploymentBundleSync otherInstance = syncOf(first, second);
        ExecutorService instances = Executors.newFixedThreadPool(2);

        // when
        List<BundleSyncOutcome> outcomes;
        try {
            Future<BundleSyncOutcome> one = instances.submit(oneInstance::sync);
            Future<BundleSyncOutcome> other = instances.submit(otherInstance::sync);
            outcomes = List.of(one.get(60, TimeUnit.SECONDS), other.get(60, TimeUnit.SECONDS));
        } finally {
            instances.shutdownNow();
        }

        // then
        assertThat(outcomes).extracting(BundleSyncOutcome::status).containsOnly(BundleSyncOutcome.Status.SYNCED);
        assertThat(outcomes).extracting(BundleSyncOutcome::imported).containsExactlyInAnyOrder(2, 0);
        assertThat(readRowsByFingerprint()).containsOnlyKeys(computeFingerprint(first), computeFingerprint(second));
    }

    @Test
    void endsWithTheLaterBundle_whenTwoInstancesStartWithDifferentBundles() throws Exception {
        // given
        X509Certificate onlyInTheEarlier = generateRootCa();
        X509Certificate onlyInTheLater = generateRootCa();
        syncOf(onlyInTheEarlier).sync();

        // when
        syncOf(onlyInTheLater).sync();

        // then
        assertThat(readRowsByFingerprint()).containsOnlyKeys(computeFingerprint(onlyInTheLater));
    }

    @Test
    void givesUpAndWritesNothing_whenAnotherInstanceHoldsTheSyncPastTheTimeout() throws Exception {
        // given
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch held = new CountDownLatch(1);
        BundleSyncOutcome outcome;
        // closing the executor waits for the other instance to commit, so a failing step leaves no lock behind
        try (ExecutorService otherInstance = Executors.newSingleThreadExecutor()) {
            try {
                Future<?> holder = otherInstance
                        .submit(() -> new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                            clusterSynchronizer
                                    .lock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE);
                            held.countDown();
                            awaitQuietly(release);
                        }));
                assertThat(held.await(15, TimeUnit.SECONDS)).isTrue();

                // when
                outcome = syncWith(createBundleManager(generateRootCa()), certificateInternalService, 1).sync();

                release.countDown();
                holder.get(15, TimeUnit.SECONDS);
            } finally {
                release.countDown();
            }
        }

        // then
        assertThat(outcome.status()).isEqualTo(BundleSyncOutcome.Status.LOCK_NOT_ACQUIRED);
        assertThat(trustedCertificateRepository.findAll()).isEmpty();
        assertThat(syncRepository.findById(TrustedCertificateSync.SINGLETON_UUID)).isEmpty();
    }

    @Test
    void clearsWhatManagedTrustLeft_whenCoreFirstStartsWithoutManagement() throws Exception {
        // given
        X509Certificate stillInTheBundle = generateRootCa();
        X509Certificate removalLeftPending = generateRootCa();
        X509Certificate managedWithValidation = generateRootCa();
        TrustedCertificate managedRow = insertManagedRow(stillInTheBundle, false);
        TrustedCertificate pendingRemoval = insertManagedRow(removalLeftPending, false);
        writer.markRemovalPending(pendingRemoval.getUuid());
        TrustedCertificate bothPurposes = insertManagedRow(managedWithValidation, true);

        // when
        syncOf(stillInTheBundle).sync();

        // then
        TrustedCertificate cleared = trustedCertificateRepository.findById(managedRow.getUuid()).orElseThrow();
        assertThat(cleared.isPlatform()).isTrue();
        assertThat(cleared.getPlatformUuid()).isNull();
        assertThat(cleared.getPlatformState()).isNull();
        assertThat(trustedCertificateRepository.findById(pendingRemoval.getUuid())).isEmpty();
        TrustedCertificate validationKept = trustedCertificateRepository.findById(bothPurposes.getUuid()).orElseThrow();
        assertThat(validationKept.isPlatform()).isFalse();
        assertThat(validationKept.isValidation()).isTrue();
        assertThat(validationKept.getPlatformUuid()).isNull();
        assertThat(validationKept.getPlatformState()).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private DeploymentBundleSync syncOf(X509Certificate... bundle) {
        return syncWith(createBundleManager(bundle));
    }

    private DeploymentBundleSync syncWith(DeploymentBundlePlatformTrust manager) {
        return syncWith(manager, certificateInternalService, DeploymentBundleSync.LOCK_TIMEOUT_SECONDS);
    }

    private DeploymentBundleSync syncWith(DeploymentBundlePlatformTrust manager, CertificateInternalService inventory,
            int lockTimeoutSeconds) {
        return new DeploymentBundleSync(manager, clusterSynchronizer, trustedCertificateRepository, writer, inventory,
                auditor, transactionManager, lockTimeoutSeconds);
    }

    private static DeploymentBundlePlatformTrust createBundleManager(X509Certificate... bundle) {
        TrustedCertificatesConfig config = mock(TrustedCertificatesConfig.class);
        when(config.getTrustedCertificates()).thenReturn(List.of(bundle));
        return new DeploymentBundlePlatformTrust(config);
    }

    private void turnOnAuditLogs() {
        AuditLoggingSettingsDto auditLogs = new AuditLoggingSettingsDto();
        auditLogs.setOutput(AuditLogOutput.ALL);
        auditLogs.setLogAllModules(true);
        auditLogs.setLogAllResources(true);
        LoggingSettingsDto logging = new LoggingSettingsDto();
        logging.setAuditLogs(auditLogs);
        logging.setEventLogs(new ResourceLoggingSettingsDto());
        settingsCache.cacheSettings(SettingsSection.LOGGING, logging);
    }

    private static X509Certificate generateRootCa() throws Exception {
        return CertificateGeneratorHelper.generateCACertificate(null, "CN=Deployment CA " + UUID.randomUUID());
    }

    private static String computeFingerprint(X509Certificate certificate) throws Exception {
        return CertificateUtil.getThumbprint(certificate);
    }

    private TrustedCertificate insertManagedRow(X509Certificate certificate, boolean validation) throws Exception {
        Certificate inventory = certificateUploader.upload(certificate);
        TrustedCertificate row = writer
                .insert(X509CertificateEntity.from(inventory), validation, true,
                        TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(row.getUuid(), UUID.randomUUID().toString());
        return row;
    }

    private void archive(Certificate certificate) {
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        stored.setArchived(true);
        certificateRepository.saveAndFlush(stored);
    }

    private Map<String, TrustedCertificate> readRowsByFingerprint() {
        return trustedCertificateRepository
                .findAllWithCertificateBy()
                .stream()
                .collect(Collectors.toMap(row -> row.getCertificate().getFingerprint(), Function.identity()));
    }

    private Map<UUID, OffsetDateTime> readUpdatedAtByRow() {
        return trustedCertificateRepository
                .findAll()
                .stream()
                .collect(Collectors.toMap(TrustedCertificate::getUuid, TrustedCertificate::getUpdatedAt));
    }

    private TrustedCertificateSync readSyncRecord() {
        return syncRepository.findById(TrustedCertificateSync.SINGLETON_UUID).orElseThrow();
    }

    private static boolean isTrustAudit(AuditLogMessage message, Operation operation) {
        return message.getLogRecord().resource().type() == Resource.TRUSTED_CERTIFICATE
                && message.getLogRecord().operation() == operation;
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await(15, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
