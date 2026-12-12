package com.otilm.core.integration.service;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.RemoveCertificateDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformSource;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkItemDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificatePlatformDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateRemoveRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateUpdateRequestDto;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.secret.UploadedFile;
import com.otilm.core.config.TrustedCertificatesConfig;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.helpers.CertificateUploader;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.service.trust.DeploymentBundlePlatformTrust;
import com.otilm.core.service.trust.PlatformTrustManager;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.mockbeans.ProducerMocks;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Trust requests and inventory deletes where the deployment configuration sets platform trust. Every Spring test
 * context manages platform trust, so each test swaps a deployment bundle manager into the trusted certificate service
 * and the certificate service, and puts the context's manager back afterwards. The bundle's rows are written as the
 * bundle sync writes them; the sync itself is covered by {@code DeploymentBundleSyncITest}.
 */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class TrustedCertificateSelfHostedITest extends BaseSpringBootTest {

    private static final String MANAGER_FIELD = "platformTrustManager";
    private static final String DEPLOYMENT_REFUSAL = DeploymentBundlePlatformTrust.NOT_MANAGED_MESSAGE;
    private static final String DEPLOYMENT_DELETE_REFUSAL = "Certificate is trusted by the platform through the "
            + "deployment configuration.";

    @Autowired
    private TrustedCertificateExternalService trustedCertificateService;
    @Autowired
    private CertificateServiceImpl certificateService;
    @Autowired
    private TrustedCertificateWriter writer;
    @Autowired
    private TrustedCertificateRepository trustedCertificateRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private X509CertificateRepository x509CertificateRepository;
    @Autowired
    private CertificateEventHistoryRepository certificateEventHistoryRepository;

    private CertificateUploader certificateUploader;
    private Object trustServiceTarget;
    private Object certificateServiceTarget;
    private PlatformTrustManager managedByTheContext;

    @BeforeEach
    void swapInTheDeploymentBundle() throws Exception {
        certificateUploader = new CertificateUploader(certificateService);
        trustServiceTarget = AopTestUtils.getUltimateTargetObject(trustedCertificateService);
        certificateServiceTarget = AopTestUtils.getUltimateTargetObject(certificateService);
        managedByTheContext = (PlatformTrustManager) ReflectionTestUtils.getField(trustServiceTarget, MANAGER_FIELD);
        TrustedCertificatesConfig config = mock(TrustedCertificatesConfig.class);
        X509Certificate bundleCertificate = generateRootCa();
        when(config.getTrustedCertificates()).thenReturn(List.of(bundleCertificate));
        DeploymentBundlePlatformTrust deploymentBundle = new DeploymentBundlePlatformTrust(config);
        ReflectionTestUtils.setField(trustServiceTarget, MANAGER_FIELD, deploymentBundle);
        ReflectionTestUtils.setField(certificateServiceTarget, MANAGER_FIELD, deploymentBundle);
    }

    @AfterEach
    void restoreTheManagedPlatform() {
        ReflectionTestUtils.setField(trustServiceTarget, MANAGER_FIELD, managedByTheContext);
        ReflectionTestUtils.setField(certificateServiceTarget, MANAGER_FIELD, managedByTheContext);
    }

    @Test
    void addsValidation_whenUpdatingABundleRowWithThePlatformPurposeKept() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa());
        TrustedCertificate bundleRow = bundleRow(ca, false);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .updateTrustedCertificates(anUpdate(EnumSet.allOf(TrustedCertificatePurpose.class), bundleRow));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        TrustedCertificate updated = trustedCertificateRepository.findById(bundleRow.getUuid()).orElseThrow();
        assertThat(updated.isValidation()).isTrue();
        assertThat(updated.isPlatform()).isTrue();
        assertThat(updated.getPlatformState()).isNull();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isTrue();
    }

    @Test
    void dropsValidation_whenUpdatingABundleRowToThePlatformPurposeOnly() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa());
        TrustedCertificate bundleRow = bundleRow(ca, true);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .updateTrustedCertificates(anUpdate(EnumSet.of(TrustedCertificatePurpose.PLATFORM), bundleRow));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        TrustedCertificate updated = trustedCertificateRepository.findById(bundleRow.getUuid()).orElseThrow();
        assertThat(updated.isValidation()).isFalse();
        assertThat(updated.isPlatform()).isTrue();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
    }

    @Test
    void updatesBothKinds_whenTheSelectionIsSentAsOneRequestPerPlatformValue() throws Exception {
        // given
        TrustedCertificate bundleRow = bundleRow(certificateUploader.upload(generateRootCa()), false);
        TrustedCertificate validationRow = validationRow(certificateUploader.upload(generateRootCa()));

        // when
        TrustedCertificateBulkResultDto bundleResult = trustedCertificateService
                .updateTrustedCertificates(anUpdate(EnumSet.allOf(TrustedCertificatePurpose.class), bundleRow));
        TrustedCertificateBulkResultDto validationResult = trustedCertificateService
                .updateTrustedCertificates(anUpdate(EnumSet.of(TrustedCertificatePurpose.VALIDATION), validationRow));

        // then
        assertThat(Stream.concat(bundleResult.getItems().stream(), validationResult.getItems().stream()))
                .allSatisfy(item -> assertThat(item.isSuccess()).isTrue());
        assertThat(trustedCertificateRepository.findById(bundleRow.getUuid()).orElseThrow())
                .extracting(TrustedCertificate::isValidation, TrustedCertificate::isPlatform)
                .containsExactly(true, true);
        assertThat(trustedCertificateRepository.findById(validationRow.getUuid()).orElseThrow())
                .extracting(TrustedCertificate::isValidation, TrustedCertificate::isPlatform)
                .containsExactly(true, false);
    }

    @Test
    void refusesOnlyTheValidationRow_whenTheUpdateAddsThePlatformPurpose() throws Exception {
        // given
        TrustedCertificate bundleRow = bundleRow(certificateUploader.upload(generateRootCa()), true);
        TrustedCertificate validationRow = validationRow(certificateUploader.upload(generateRootCa()));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .updateTrustedCertificates(
                        anUpdate(EnumSet.allOf(TrustedCertificatePurpose.class), bundleRow, validationRow));

        // then
        assertThat(result.getItems())
                .extracting(TrustedCertificateBulkItemDto::isSuccess, TrustedCertificateBulkItemDto::getMessage)
                .containsExactly(tuple(true, null), tuple(false, DEPLOYMENT_REFUSAL));
        assertThat(trustedCertificateRepository.findById(validationRow.getUuid()).orElseThrow().isPlatform()).isFalse();
    }

    @Test
    void refusesOnlyTheBundleRow_whenTheUpdateDropsThePlatformPurpose() throws Exception {
        // given
        TrustedCertificate bundleRow = bundleRow(certificateUploader.upload(generateRootCa()), true);
        TrustedCertificate validationRow = validationRow(certificateUploader.upload(generateRootCa()));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .updateTrustedCertificates(
                        anUpdate(EnumSet.of(TrustedCertificatePurpose.VALIDATION), bundleRow, validationRow));

        // then
        assertThat(result.getItems())
                .extracting(TrustedCertificateBulkItemDto::isSuccess, TrustedCertificateBulkItemDto::getMessage)
                .containsExactly(tuple(false, DEPLOYMENT_REFUSAL), tuple(true, null));
        assertThat(trustedCertificateRepository.findById(bundleRow.getUuid()).orElseThrow().isPlatform()).isTrue();
    }

    @Test
    void removesTheValidationRowAndRefusesTheBundleRow_whenRemovingBoth() throws Exception {
        // given
        TrustedCertificate bundleRow = bundleRow(certificateUploader.upload(generateRootCa()), true);
        Certificate validationCa = certificateUploader.upload(generateRootCa());
        TrustedCertificate validationRow = validationRow(validationCa);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .removeTrustedCertificates(aRemove(bundleRow, validationRow));

        // then
        assertThat(result.getItems())
                .extracting(TrustedCertificateBulkItemDto::isSuccess, TrustedCertificateBulkItemDto::getMessage)
                .containsExactly(tuple(false, DEPLOYMENT_REFUSAL), tuple(true, null));
        assertThat(trustedCertificateRepository.findById(bundleRow.getUuid())).isPresent();
        assertThat(trustedCertificateRepository.findById(validationRow.getUuid())).isEmpty();
        assertThat(certificateRepository.findByUuid(validationCa.getUuid())).isPresent();
    }

    @Test
    void refusesTheItem_whenAddingFromTheInventoryWithThePlatformPurpose() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa());
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateUuids(List.of(ca.getUuid().toString()));
        request.setPurposes(EnumSet.allOf(TrustedCertificatePurpose.class));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo(DEPLOYMENT_REFUSAL);
        });
        assertThat(trustedCertificateRepository.findByCertificateUuid(ca.getUuid())).isEmpty();
    }

    @Test
    void storesNothing_whenAddingANewFileWithThePlatformPurpose() throws Exception {
        // given
        X509Certificate newToTheInventory = generateRootCa();
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateContent(new UploadedFile(newToTheInventory.getEncoded()));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo(DEPLOYMENT_REFUSAL);
        });
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(newToTheInventory))).isEmpty();
    }

    @Test
    void refusesWithTheDeploymentMessage_whenDeletingABundleCertificate() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa());
        bundleRow(ca, false);

        // when
        ThrowingCallable delete = () -> certificateService.deleteCertificate(ca.getSecuredUuid());

        // then
        assertThatThrownBy(delete)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining(DEPLOYMENT_DELETE_REFUSAL);
        assertThat(certificateRepository.findByUuid(ca.getUuid())).isPresent();
    }

    @Test
    void recordsEachRefusal_whenBulkDeletingABundleCertificateAndAValidationCertificate() throws Exception {
        // given
        Certificate bundleCa = certificateUploader.upload(generateRootCa());
        bundleRow(bundleCa, true);
        Certificate validationCa = certificateUploader.upload(generateRootCa());
        validationRow(validationCa);
        RemoveCertificateDto request = new RemoveCertificateDto();
        request.setUuids(List.of(bundleCa.getUuid().toString(), validationCa.getUuid().toString()));

        // when
        certificateService.bulkDeleteCertificate(SecurityFilter.create(), request);

        // then
        assertThat(failedDeleteMessages(bundleCa)).containsExactly(DEPLOYMENT_DELETE_REFUSAL);
        assertThat(failedDeleteMessages(validationCa)).containsExactly("Certificate is trusted. Remove trust first.");
        assertThat(certificateRepository.findByUuid(bundleCa.getUuid())).isPresent();
        assertThat(certificateRepository.findByUuid(validationCa.getUuid())).isPresent();
    }

    @Test
    void reportsTheBundleSync_whenReadingThePlatformTrust() {
        // given
        var failedSync = "Some certificates of the deployment configuration could not be synced";
        writer.recordSyncSucceeded(OffsetDateTime.now(ZoneOffset.UTC));
        writer.recordSyncFailed(failedSync);

        // when
        TrustedCertificatePlatformDto platform = trustedCertificateService.getPlatformTrust();

        // then
        assertThat(platform.isManaged()).isFalse();
        assertThat(platform.getSource()).isEqualTo(TrustedCertificatePlatformSource.DEPLOYMENT);
        assertThat(platform.getSync().isInitialImportDone()).isTrue();
        assertThat(platform.getSync().getLastError()).isEqualTo(failedSync);
        assertThat(platform.getSync().getLastApply()).isNull();
    }

    @Test
    void reportsTheSyncNotDone_whenReadingThePlatformTrustBeforeTheFirstSync() {
        // given — no sync has run since the upgrade

        // when
        TrustedCertificatePlatformDto platform = trustedCertificateService.getPlatformTrust();

        // then
        assertThat(platform.getSync().isInitialImportDone()).isFalse();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private TrustedCertificate bundleRow(Certificate certificate, boolean validation) {
        return writer.insert(X509CertificateEntity.from(certificate), validation, true, null);
    }

    private TrustedCertificate validationRow(Certificate certificate) {
        return writer.insert(X509CertificateEntity.from(certificate), true, false, null);
    }

    private List<String> failedDeleteMessages(Certificate certificate) {
        return certificateEventHistoryRepository
                .findByCertificateOrderByCreatedDesc(certificate)
                .stream()
                .filter(history -> history.getEvent() == CertificateEvent.DELETE
                        && history.getStatus() == CertificateEventStatus.FAILED)
                .map(CertificateEventHistory::getMessage)
                .toList();
    }

    private static TrustedCertificateUpdateRequestDto anUpdate(Set<TrustedCertificatePurpose> purposes,
            TrustedCertificate... rows) {
        TrustedCertificateUpdateRequestDto request = new TrustedCertificateUpdateRequestDto();
        request.setUuids(Stream.of(rows).map(row -> row.getUuid().toString()).toList());
        request.setPurposes(purposes);
        return request;
    }

    private static TrustedCertificateRemoveRequestDto aRemove(TrustedCertificate... rows) {
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(Stream.of(rows).map(row -> row.getUuid().toString()).toList());
        return request;
    }

    private static X509Certificate generateRootCa() throws Exception {
        return CertificateGeneratorHelper.generateCACertificate(null, "CN=Self-hosted CA " + UUID.randomUUID());
    }
}
