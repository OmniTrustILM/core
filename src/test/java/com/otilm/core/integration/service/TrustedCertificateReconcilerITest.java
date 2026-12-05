package com.otilm.core.integration.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateApplyState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateLastApplyDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificatePlatformDto;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.enums.ActorType;
import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.logging.AuditLoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.ResourceLoggingSettingsDto;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.helpers.CertificateUploader;
import com.otilm.core.logging.LoggingHelper;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.service.trust.PlatformRecord;
import com.otilm.core.service.trust.ReconcileOutcome;
import com.otilm.core.service.trust.TrustedCertificateImporter;
import com.otilm.core.service.trust.TrustedCertificateReconciler;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.WireMockPorts;
import com.otilm.core.util.mockbeans.ProducerMocks;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.verify;

@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class TrustedCertificateReconcilerITest extends BaseSpringBootTest {

    private static final String BASE_PATH = "/api/v1/trusted-certificates";
    private static final String PLATFORM_UUID = "abfbc322-29e1-11ed-a261-0242ac120002";

    @RegisterExtension
    static WireMockExtension wireMockServer = WireMockExtension
            .newInstance()
            .options(wireMockConfig().port(WireMockPorts.PROVISIONING_API))
            .build();

    @Autowired
    private TrustedCertificateReconciler reconciler;
    @Autowired
    private TrustedCertificateImporter importer;
    @Autowired
    private TrustedCertificateExternalService platformTrustService;
    @Autowired
    private TrustedCertificateWriter writer;
    @Autowired
    private TrustedCertificateRepository trustedCertificateRepository;
    @Autowired
    private TrustedCertificateSyncRepository syncRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateServiceImpl certificateService;
    @Autowired
    private ClusterOperationSynchronizer clusterSynchronizer;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private SettingsCache settingsCache;

    private CertificateUploader certificateUploader;

    @BeforeEach
    void createUploader() {
        certificateUploader = new CertificateUploader(certificateService);
    }

    @Test
    void importsOnce_whenThePlatformBecomesReachableAfterAnOutage() throws Exception {
        // given
        X509Certificate onThePlatform = generateRootCa();
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(503)));
        reconciler.reconcile();
        boolean importDoneDuringTheOutage = readSyncRecord().isInitialImportDone();
        stubList(onThePlatform, PLATFORM_UUID, "applied");

        // when
        reconciler.reconcile();
        reconciler.reconcile();

        // then
        assertThat(importDoneDuringTheOutage).isFalse();
        assertThat(trustedCertificateRepository.count()).isEqualTo(1);
        Certificate imported = certificateRepository
                .findByFingerprint(CertificateUtil.getThumbprint(onThePlatform))
                .orElseThrow();
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(imported.getUuid()).orElseThrow();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.isValidation()).isFalse();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLIED);
        assertThat(readSyncRecord().isInitialImportDone()).isTrue();
        assertThat(readSyncRecord().getLastError()).isNull();
        assertThat(readSyncRecord().getLastSuccessfulCheckAt()).isNotNull();
    }

    @Test
    void recordsTheImportInTheAuditLog_whenAPlatformCertificateIsImported() throws Exception {
        // given
        turnOnAuditLogs();
        stubList(generateRootCa(), PLATFORM_UUID, "applied");

        // when
        reconciler.reconcile();

        // then
        UUID importedRow = trustedCertificateRepository.findAll().getFirst().getUuid();
        verify(auditLogsProducer)
                .produceMessage(
                        argThat(message -> message.getLogRecord().resource().type() == Resource.TRUSTED_CERTIFICATE
                                && message.getLogRecord().operation() == Operation.CREATE
                                && message.getLogRecord().resource().objects().getFirst().uuid().equals(importedRow)));
    }

    @Test
    void addsThePlatformPurpose_whenImportingACertificateTrustedForValidation() throws Exception {
        // given
        X509Certificate generated = generateRootCa();
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate validationOnly = writer.insert(X509CertificateEntity.from(ca), true, false, null);
        stubList(generated, PLATFORM_UUID, "applied");

        // when
        reconciler.reconcile();

        // then
        assertThat(trustedCertificateRepository.count()).isEqualTo(1);
        TrustedCertificate row = trustedCertificateRepository.findById(validationOnly.getUuid()).orElseThrow();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
    }

    @Test
    void linksTheArchivedInventoryCertificate_whenImporting() throws Exception {
        // given
        X509Certificate generated = generateRootCa();
        Certificate archived = certificateUploader.upload(generated);
        archived.setArchived(true);
        certificateRepository.saveAndFlush(archived);
        stubList(generated, PLATFORM_UUID, "applied");

        // when
        reconciler.reconcile();

        // then
        assertThat(certificateRepository.count()).isEqualTo(1);
        assertThat(trustedCertificateRepository.findByCertificateUuid(archived.getUuid())).isPresent();
    }

    @Test
    void keepsThePurposesAndMarksTheRowMissing_whenThePlatformNoLongerListsIt() throws Exception {
        // given
        TrustedCertificate bothPurposes = persistPlatformRow(true, TrustedCertificatePlatformState.APPLIED);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));

        // when
        reconciler.reconcile();

        // then
        TrustedCertificate missing = trustedCertificateRepository.findById(bothPurposes.getUuid()).orElseThrow();
        assertThat(missing.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.MISSING);
        assertThat(missing.getPlatformStateMessage()).isEqualTo("Removed on the platform");
        assertThat(missing.isValidation()).isTrue();
        assertThat(missing.isPlatform()).isTrue();
    }

    @Test
    void recordsCoresMessage_whenThePlatformReportsAFailedDeployment() throws Exception {
        // given
        X509Certificate generated = generateRootCa();
        TrustedCertificate row = persistPlatformRow(generated, false, TrustedCertificatePlatformState.APPLYING);
        stubList(generated, PLATFORM_UUID, "failed");

        // when
        reconciler.reconcile();

        // then
        TrustedCertificate failed = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(failed.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.FAILED);
        assertThat(failed.getPlatformStateMessage()).isEqualTo("The platform deployment failed");
    }

    @Test
    void deletesTheRow_whenThePlatformConfirmedARemovalThatLeftNoPurpose() throws Exception {
        // given
        TrustedCertificate removal = persistPlatformRow(false, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(removal.getUuid());
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));

        // when
        reconciler.reconcile();

        // then
        assertThat(trustedCertificateRepository.findById(removal.getUuid())).isEmpty();
    }

    @Test
    void marksTheRemovalFailed_whenThePlatformStillTrustsARemovedCertificate() throws Exception {
        // given — the delete never reached the platform, which still lists the certificate as applied
        X509Certificate generated = generateRootCa();
        TrustedCertificate removal = persistPlatformRow(generated, false, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(removal.getUuid());
        writer.recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVING, null, OffsetDateTime.now());
        stubList(generated, PLATFORM_UUID, "applied");

        // when
        reconciler.reconcile();

        // then
        TrustedCertificate failed = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(failed.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
        assertThat(failed.getPlatformStateMessage()).isEqualTo("The platform removal failed");
    }

    @Test
    void keepsTheRemovalFailed_whenThePlatformListsTheCertificateAsBeingRemoved() throws Exception {
        // given — the apply after the delete failed, so the platform holds the removal without deploying it
        X509Certificate generated = generateRootCa();
        TrustedCertificate removal = persistPlatformRow(generated, false, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(removal.getUuid());
        writer
                .recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVAL_FAILED,
                        "The platform removal failed", OffsetDateTime.now());
        stubList(generated, PLATFORM_UUID, "removing");

        // when
        reconciler.reconcile();

        // then
        assertThat(trustedCertificateRepository.findById(removal.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
    }

    @Test
    void reportsTheOutage_whenThePlatformCannotBeReached() throws Exception {
        // given
        OffsetDateTime lastChecked = OffsetDateTime.now().minusHours(2).truncatedTo(ChronoUnit.SECONDS);
        TrustedCertificate platformRow = persistPlatformRow(false, TrustedCertificatePlatformState.APPLIED);
        writer.recordObserved(platformRow.getUuid(), TrustedCertificatePlatformState.APPLIED, null, lastChecked);
        TrustedCertificate removal = persistPlatformRow(false, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(removal.getUuid());
        writer.recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVING, null, lastChecked);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(503)));

        // when
        ReconcileOutcome outcome = reconciler.reconcile();

        // then
        assertThat(outcome.status()).isEqualTo(ReconcileOutcome.Status.PLATFORM_UNREACHABLE);
        TrustedCertificate unknown = trustedCertificateRepository.findById(platformRow.getUuid()).orElseThrow();
        assertThat(unknown.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.UNKNOWN);
        assertThat(unknown.getPlatformStateMessage()).isEqualTo("The platform could not be reached");
        assertThat(unknown.getPlatformStateCheckedAt().toInstant()).isEqualTo(lastChecked.toInstant());
        assertThat(trustedCertificateRepository.findById(removal.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.REMOVING);
        assertThat(readSyncRecord().getLastError()).isEqualTo("The platform could not be reached");
        assertThat(readSyncRecord().isInitialImportDone()).isFalse();
    }

    @Test
    void keepsAMissingRowMissing_whenThePlatformCannotBeReached() throws Exception {
        // given — the last comparison found the certificate gone from the platform
        TrustedCertificate missing = persistPlatformRow(false, TrustedCertificatePlatformState.MISSING);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(503)));

        // when
        reconciler.reconcile();

        // then
        assertThat(trustedCertificateRepository.findById(missing.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.MISSING);
    }

    @Test
    void skipsTheRun_whenAnotherNodeHoldsTheLock() throws Exception {
        // given
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        CountDownLatch lockHeld = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        // closing the executor waits for the other node to commit, so a failing assertion leaves no lock behind
        try (ExecutorService otherNode = Executors.newSingleThreadExecutor()) {
            try {
                Future<?> holder = otherNode
                        .submit(() -> new TransactionTemplate(transactionManager).execute(status -> {
                            clusterSynchronizer
                                    .tryLock(ClusterOperationSynchronizer.Operation.TRUSTED_CERTIFICATE_RECONCILE);
                            lockHeld.countDown();
                            awaitRelease(release);
                            return null;
                        }));
                assertThat(lockHeld.await(10, TimeUnit.SECONDS)).isTrue();

                // when
                ReconcileOutcome outcome = reconciler.reconcile();

                // then
                assertThat(outcome.status()).isEqualTo(ReconcileOutcome.Status.LOCKED_ELSEWHERE);
                assertThat(trustedCertificateRepository.count()).isZero();
                release.countDown();
                holder.get(10, TimeUnit.SECONDS);
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void importsTheOthersAndCompletesTheImport_whenOneCertificateCannotBeStored() throws Exception {
        // given — PostgreSQL cannot store a NUL character in text, which Go accepts in a subject
        X509Certificate unstorable = generateRootCaNamed("bad\u0000name");
        X509Certificate storable = generateRootCa();
        stubList(List.of(unstorable, storable), List.of("p1", "p2"));

        // when
        reconciler.reconcile();

        // then
        assertThat(trustedCertificateRepository.count()).isEqualTo(1);
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(storable))).isPresent();
        assertThat(readSyncRecord().isInitialImportDone()).isTrue();
        assertThat(readSyncRecord().getLastError()).isEqualTo("Some platform certificates could not be imported");
    }

    @Test
    void importsTheCertificate_whenThePlatformHoldsItAsPemWithTextBeforeIt() throws Exception {
        // given — a 2.20.0 client sent a PKCS#12 export, and the platform stored the bytes it received
        X509Certificate generated = generateRootCa();
        byte[] exported = ("Bag Attributes\n    localKeyID: 01 00 00 00\nsubject=CN=Exported CA\n"
                + encodePem(generated)).getBytes(StandardCharsets.US_ASCII);
        stubListContent(PLATFORM_UUID, exported);

        // when
        reconciler.reconcile();

        // then
        Certificate imported = certificateRepository
                .findByFingerprint(CertificateUtil.getThumbprint(generated))
                .orElseThrow();
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(imported.getUuid()).orElseThrow();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(readSyncRecord().getLastError()).isNull();
    }

    @Test
    void reportsTheImportIncomplete_whenAPlatformRecordIsNotACertificate() throws Exception {
        // given
        byte[] notACertificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                .getBytes(StandardCharsets.US_ASCII);
        stubListContent(PLATFORM_UUID, notACertificate);

        // when
        reconciler.reconcile();

        // then
        assertThat(trustedCertificateRepository.count()).isZero();
        assertThat(readSyncRecord().isInitialImportDone()).isTrue();
        assertThat(readSyncRecord().getLastError()).isEqualTo("Some platform certificates could not be imported");
    }

    @Test
    void recordsThePlatformUuid_whenARowLostTheAnswerToItsCreate() throws Exception {
        // given — the platform stored the certificate, but its answer never reached Core
        X509Certificate generated = generateRootCa();
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate withoutPlatformUuid = writer
                .insert(X509CertificateEntity.from(ca), false, true, TrustedCertificatePlatformState.FAILED);
        stubList(generated, PLATFORM_UUID, "applied");

        // when
        reconciler.reconcile();

        // then
        TrustedCertificate row = trustedCertificateRepository.findById(withoutPlatformUuid.getUuid()).orElseThrow();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLIED);
    }

    @Test
    void followsTheCertificate_whenThePlatformListsItUnderAnotherUuid() throws Exception {
        // given — an operator deleted the certificate on the platform and added it again, which gave it a new uuid
        X509Certificate generated = generateRootCa();
        TrustedCertificate removal = persistPlatformRow(generated, false, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(removal.getUuid());
        writer.recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVING, null, OffsetDateTime.now());
        String readdedUuid = "c0ffee00-29e1-11ed-a261-0242ac120002";
        stubList(generated, readdedUuid, "applied");

        // when
        reconciler.reconcile();

        // then
        TrustedCertificate row = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(row.getPlatformUuid()).isEqualTo(readdedUuid);
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
    }

    @Test
    void recordsTheImportAsCores_whenAUserRequestRunsTheComparison() throws Exception {
        // given
        turnOnAuditLogs();
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        LoggingHelper.putActorInfoWhenNull(ActorType.USER, UUID.randomUUID().toString(), "administrator");

        // when
        try {
            reconciler.reconcile();
        } finally {
            LoggingHelper.clearActorInfo();
        }

        // then
        verify(auditLogsProducer)
                .produceMessage(argThat(message -> message.getLogRecord().operation() == Operation.CREATE
                        && message.getLogRecord().actor().type() == ActorType.CORE));
    }

    @Test
    void recordsTheDeploymentSucceeded_whenTheComparisonReadsItsStatus() throws Exception {
        // given
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        stubApplyStatus(4512, "Deployed", null);

        // when
        reconciler.reconcile();

        // then
        TrustedCertificateLastApplyDto lastApply = readLastApply();
        assertThat(lastApply.getDeploymentId()).isEqualTo("4512");
        assertThat(lastApply.getState()).isEqualTo(TrustedCertificateApplyState.SUCCEEDED);
        assertThat(lastApply.getFinishedAt()).isNotNull();
    }

    @Test
    void recordsTheDeploymentFailed_whenTheComparisonReadsItsStatus() throws Exception {
        // given
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        stubApplyStatus(4512, "DeploymentFailed", "helm upgrade timed out");

        // when
        reconciler.reconcile();

        // then
        assertThat(readLastApply().getState()).isEqualTo(TrustedCertificateApplyState.FAILED);
    }

    @Test
    void warnsOnce_whenTheComparisonSeesTheSameFailedDeploymentAgain() throws Exception {
        // given
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        stubApplyStatus(4512, "DeploymentFailed", "helm upgrade timed out");
        Logger trackerLogger = (Logger) LoggerFactory
                .getLogger("com.otilm.core.service.trust.TrustedCertificateDeploymentTracker");
        ListAppender<ILoggingEvent> logged = new ListAppender<>();
        logged.start();
        trackerLogger.addAppender(logged);

        // when
        try {
            reconciler.reconcile();
            reconciler.reconcile();
        } finally {
            trackerLogger.detachAppender(logged);
        }

        // then
        assertThat(logged.list)
                .filteredOn(event -> event.getLevel() == Level.WARN)
                .singleElement()
                .satisfies(event -> assertThat(event.getFormattedMessage())
                        .contains("4512")
                        .contains("helm upgrade timed out"));
    }

    @Test
    void leavesTheLastDeploymentAbsent_whenThePlatformReportsNoDeploymentStatus() throws Exception {
        // given — an older provisioning answers 404 for the apply status
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH + "/apply")).willReturn(aResponse().withStatus(404)));

        // when
        reconciler.reconcile();

        // then
        TrustedCertificatePlatformDto platform = platformTrustService.getPlatformTrust();
        assertThat(platform.getSync().getLastApply()).isNull();
        assertThat(platform.getSync().getLastError()).isNull();
    }

    @Test
    void keepsThePlatformErrorTextOutOfThePlatformRead_whenTheDeploymentFailed() throws Exception {
        // given
        stubList(generateRootCa(), PLATFORM_UUID, "applied");
        String platformErrorText = "helm upgrade timed out at 10.0.4.7";
        stubApplyStatus(4512, "DeploymentFailed", platformErrorText);
        reconciler.reconcile();

        // when
        String answered = new ObjectMapper()
                .findAndRegisterModules()
                .writeValueAsString(platformTrustService.getPlatformTrust());

        // then
        assertThat(answered).contains("4512").doesNotContain(platformErrorText);
    }

    @Test
    void keepsAConcurrentRemoval_whenTheImportOfTheSameCertificateWaitsForIt() throws Exception {
        // given — a validation-only row; another request adds and then removes platform trust while the import runs
        X509Certificate generated = generateRootCa();
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate row = writer.insert(X509CertificateEntity.from(ca), true, false, null);
        PlatformRecord onPlatform = new PlatformRecord(PLATFORM_UUID, null, generated.getEncoded(),
                TrustedCertificatePlatformState.APPLIED, null);
        var otherRequest = new TransactionTemplate(transactionManager);
        ExecutorService imports = Executors.newSingleThreadExecutor();
        AtomicReference<Future<Boolean>> importAfterTheOtherRequest = new AtomicReference<>();

        try {
            // when
            otherRequest.executeWithoutResult(status -> {
                writer.addPurposes(row.getUuid(), false, true);
                writer.dropPurposes(row.getUuid(), false, true);
                importAfterTheOtherRequest
                        .set(imports.submit(() -> importer.importRecord(onPlatform, OffsetDateTime.now())));
                giveTimeToFinish(importAfterTheOtherRequest.get());
            });
            imports.shutdown();
            assertThat(imports.awaitTermination(20, TimeUnit.SECONDS)).isTrue();
        } finally {
            imports.shutdownNow();
        }

        // then
        assertThat(importAfterTheOtherRequest.get().get()).isFalse();
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * Waits a moment for a concurrent write: one that takes no lock commits within it, one that waits for a lock does
     * not.
     */
    private static void giveTimeToFinish(Future<?> write) {
        try {
            write.get(2, TimeUnit.SECONDS);
        } catch (TimeoutException waitingForALock) {
            // the write commits once the caller's transaction ends
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        }
    }

    private TrustedCertificateLastApplyDto readLastApply() {
        return platformTrustService.getPlatformTrust().getSync().getLastApply();
    }

    private static void stubApplyStatus(long deploymentId, String state, String error) {
        String finishedAt = state.startsWith("Deploy") && !state.equals("DeploymentStarted")
                ? ",\"finishedAt\":\"2026-11-30T10:02:00Z\""
                : "";
        String errorField = error == null ? "" : ",\"error\":\"%s\"".formatted(error);
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH + "/apply"))
                        .willReturn(okJson(
                                "{\"deploymentId\":%d,\"state\":\"%s\",\"startedAt\":\"2026-11-30T10:00:00Z\"%s%s}"
                                        .formatted(deploymentId, state, finishedAt, errorField))));
    }

    private static X509Certificate generateRootCa() throws Exception {
        return CertificateGeneratorHelper.generateCACertificate(null, "CN=Platform CA " + UUID.randomUUID());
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

    private static X509Certificate generateRootCaNamed(String commonName) throws Exception {
        KeyPair keyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        X500Name name = new X500NameBuilder().addRDN(BCStyle.CN, new DERUTF8String(commonName)).build();
        Date start = new Date();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
                BigInteger.valueOf(System.nanoTime()), start, new Date(start.getTime() + 86_400_000L * 365), name,
                keyPair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        return new JcaX509CertificateConverter()
                .getCertificate(
                        builder.build(new JcaContentSignerBuilder("SHA256WithRSA").build(keyPair.getPrivate())));
    }

    private static void stubList(List<X509Certificate> certificates, List<String> platformUuids) throws Exception {
        StringBuilder items = new StringBuilder();
        for (int i = 0; i < certificates.size(); i++) {
            String content = Base64.getEncoder().encodeToString(certificates.get(i).getEncoded());
            items
                    .append(i == 0 ? "" : ",")
                    .append("{\"uuid\":\"%s\",\"certificateContent\":\"%s\",\"state\":\"applied\"}"
                            .formatted(platformUuids.get(i), content));
        }
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[" + items + "]")));
    }

    private TrustedCertificateSync readSyncRecord() {
        return syncRepository.findById(TrustedCertificateSync.SINGLETON_UUID).orElseThrow();
    }

    private TrustedCertificate persistPlatformRow(boolean validation, TrustedCertificatePlatformState state)
            throws Exception {
        return persistPlatformRow(generateRootCa(), validation, state);
    }

    private TrustedCertificate persistPlatformRow(X509Certificate generated, boolean validation,
            TrustedCertificatePlatformState state) throws Exception {
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate row = writer.insert(X509CertificateEntity.from(ca), validation, true, state);
        writer.recordPlatformUuid(row.getUuid(), PLATFORM_UUID);
        return row;
    }

    private static void stubList(X509Certificate certificate, String platformUuid, String state) throws Exception {
        String content = Base64.getEncoder().encodeToString(certificate.getEncoded());
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[{\"uuid\":\"%s\",\"certificateContent\":\"%s\",\"state\":\"%s\"}]"
                                .formatted(platformUuid, content, state))));
    }

    private static void stubListContent(String platformUuid, byte[] content) {
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[{\"uuid\":\"%s\",\"certificateContent\":\"%s\",\"state\":\"applied\"}]"
                                .formatted(platformUuid, Base64.getEncoder().encodeToString(content)))));
    }

    private static String encodePem(X509Certificate certificate) throws Exception {
        String body = Base64
                .getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(certificate.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    }

    private static void awaitRelease(CountDownLatch release) {
        try {
            if (!release.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("The test never released the lock");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
