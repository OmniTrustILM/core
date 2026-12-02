package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformSource;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.client.trustedcertificate.v2.PlatformBundleCertificateDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateApplyRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificatePlatformDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateRemoveRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateUpdateRequestDto;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.settings.CertificateSettingsDto;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.trust.PlatformApplyResult;
import com.otilm.core.service.trust.PlatformRecord;
import com.otilm.core.service.trust.PlatformTrustEntry;
import com.otilm.core.service.trust.PlatformTrustManager;
import com.otilm.core.service.trust.PlatformTrustNotManagedException;
import com.otilm.core.service.trust.TrustedCertificateAuditor;
import com.otilm.core.service.trust.TrustedCertificateReconciler;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.settings.SettingsCache;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Paths a Spring test cannot reach: where ILM does not manage platform trust, which every Spring test context does, and
 * a Remove landing while the platform stores a certificate, which the provisioning client's read timeout keeps out of
 * reach there.
 */
@ExtendWith(MockitoExtension.class)
class TrustedCertificateServiceImplTest {

    @Mock
    private TrustedCertificateRepository trustedCertificateRepository;
    @Mock
    private TrustedCertificateSyncRepository trustedCertificateSyncRepository;
    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private CertificateContentRepository certificateContentRepository;
    @Mock
    private TrustedCertificateWriter writer;
    @Mock
    private PlatformTrustManager platformTrustManager;
    @Mock
    private AuthorizationEnforcer authorizationEnforcer;
    @Mock
    private CertificateTypeHandlerRegistry certificateTypeHandlerRegistry;
    @Mock
    private CertificateUploadService certificateUploadService;
    @Mock
    private TrustedCertificateAuditor auditor;
    @Mock
    private TrustedCertificateReconciler reconciler;

    @InjectMocks
    private TrustedCertificateServiceImpl service;

    private PlatformSettingsDto originalPlatformSettings;

    @BeforeEach
    void cacheThirtyDayExpiringThreshold() {
        originalPlatformSettings = SettingsCache.getSettings(SettingsSection.PLATFORM);
        CertificateValidationSettingsDto validation = new CertificateValidationSettingsDto();
        validation.setExpiringThreshold(30);
        CertificateSettingsDto certificates = new CertificateSettingsDto();
        certificates.setValidation(validation);
        PlatformSettingsDto platform = new PlatformSettingsDto();
        platform.setCertificates(certificates);
        new SettingsCache().cacheSettings(SettingsSection.PLATFORM, platform);
    }

    @AfterEach
    void restoreTheSettingsCache() {
        new SettingsCache()
                .cacheSettings(SettingsSection.PLATFORM,
                        originalPlatformSettings != null ? originalPlatformSettings : new PlatformSettingsDto());
    }

    @Test
    void throwsNotManaged_whenAddingThePlatformPurposeWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateUuids(List.of(UUID.randomUUID().toString()));
        request.setPurposes(EnumSet.allOf(TrustedCertificatePurpose.class));

        // when
        ThrowingCallable add = () -> service.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(PlatformTrustNotManagedException.class);
        verifyNoInteractions(certificateRepository, writer);
    }

    @Test
    void marksTheExpiringBundleCertificate_whenReadingTheDeploymentBundle() {
        // given
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        PlatformBundleCertificateDto expiringSoon = aBundleCertificate("CN=Soon", now.plusDays(10));
        PlatformBundleCertificateDto expiringLater = aBundleCertificate("CN=Later", now.plusDays(90));
        when(platformTrustManager.isManaged()).thenReturn(false);
        when(platformTrustManager.source()).thenReturn(TrustedCertificatePlatformSource.DEPLOYMENT);
        when(platformTrustManager.bundle()).thenReturn(List.of(expiringSoon, expiringLater));

        // when
        TrustedCertificatePlatformDto platform = service.getPlatformTrust();

        // then
        assertThat(platform.isManaged()).isFalse();
        assertThat(platform.getSource()).isEqualTo(TrustedCertificatePlatformSource.DEPLOYMENT);
        assertThat(platform.getSync()).isNull();
        assertThat(platform.getCertificates())
                .extracting(PlatformBundleCertificateDto::getSubject, PlatformBundleCertificateDto::isExpiring)
                .containsExactly(tuple("CN=Soon", true), tuple("CN=Later", false));
        verifyNoInteractions(trustedCertificateSyncRepository);
    }

    @Test
    void throwsNotManaged_whenUpdatingToThePlatformWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);
        TrustedCertificateUpdateRequestDto request = new TrustedCertificateUpdateRequestDto();
        request.setUuids(List.of(UUID.randomUUID().toString()));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        ThrowingCallable update = () -> service.updateTrustedCertificates(request);

        // then
        assertThatThrownBy(update).isInstanceOf(PlatformTrustNotManagedException.class);
        verifyNoInteractions(trustedCertificateRepository, writer);
    }

    @Test
    void endsTheRemovalLocally_whenDroppingThePlatformWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);
        TrustedCertificate bothPurposes = aTrustedRow(true, true);
        when(trustedCertificateRepository.findWithCertificateByUuid(bothPurposes.getUuid()))
                .thenReturn(Optional.of(bothPurposes));
        TrustedCertificateUpdateRequestDto request = new TrustedCertificateUpdateRequestDto();
        request.setUuids(List.of(bothPurposes.getUuid().toString()));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = service.updateTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        verify(writer).setPurposes(bothPurposes.getUuid(), true, false);
        verify(writer).clearRemovalPending(bothPurposes.getUuid());
        verify(platformTrustManager, never()).delete(any());
        verify(platformTrustManager, never()).apply();
    }

    @Test
    void deletesThePlatformRowAtOnce_whenRemovingWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);
        TrustedCertificate platformOnly = aTrustedRow(false, true);
        when(trustedCertificateRepository.findWithCertificateByUuid(platformOnly.getUuid()))
                .thenReturn(Optional.of(platformOnly));
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(platformOnly.getUuid().toString()));

        // when
        TrustedCertificateBulkResultDto result = service.removeTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        verify(writer).delete(platformOnly.getUuid());
        verify(platformTrustManager, never()).delete(any());
    }

    @Test
    void throwsNotManaged_whenReapplyingWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);

        // when
        ThrowingCallable reapply = () -> service.applyTrustedCertificates(new TrustedCertificateApplyRequestDto());

        // then
        assertThatThrownBy(reapply).isInstanceOf(PlatformTrustNotManagedException.class);
        verifyNoInteractions(trustedCertificateRepository, writer);
    }

    @Test
    void listsNoPlatformTrustForV1_wherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);

        // when
        List<PlatformTrustEntry> listed = service.listPlatformTrust();

        // then
        assertThat(listed).isEmpty();
        verifyNoInteractions(trustedCertificateRepository);
    }

    @Test
    void throwsNotFoundForV1_whenReadingWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);

        // when
        ThrowingCallable get = () -> service.getPlatformTrustEntry("p1");

        // then
        assertThatThrownBy(get).isInstanceOf(NotFoundException.class);
        verifyNoInteractions(trustedCertificateRepository);
    }

    @Test
    void throwsNotManagedForV1_whenCreatingWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);

        // when
        ThrowingCallable create = () -> service.addPlatformTrust("pem".getBytes(StandardCharsets.US_ASCII));

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessage("Platform trust is not managed in this deployment");
        verifyNoInteractions(authorizationEnforcer, certificateRepository, writer);
        verify(platformTrustManager, never()).create(any());
    }

    @Test
    void throwsNotFoundForV1_whenDeletingWherePlatformTrustIsNotManaged() {
        // given
        when(platformTrustManager.isManaged()).thenReturn(false);

        // when
        ThrowingCallable delete = () -> service.removePlatformTrust("p1");

        // then
        assertThatThrownBy(delete).isInstanceOf(NotFoundException.class);
        verifyNoInteractions(trustedCertificateRepository, writer);
        verify(platformTrustManager, never()).delete(any());
    }

    @Test
    void deletesWhatThePlatformStored_whenThePlatformPurposeIsRemovedWhileTheCreateIsInFlight() {
        // given — a Remove lands between the create and its answer, so the row is no longer trusted for the platform
        UUID certificateUuid = UUID.randomUUID();
        X509CertificateEntity ca = aCertificate()
                .withUuid(certificateUuid)
                .withSubjectType(CertificateSubjectType.ROOT_CA)
                .withNotAfter(new Date(System.currentTimeMillis() + 365L * 86_400_000L))
                .withCertificateContentId(1L)
                .build();
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(new byte[]{0x30, 0x00}));
        TrustedCertificate row = new TrustedCertificate();
        row.setUuid(UUID.randomUUID());
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(certificateRepository.findByUuid(certificateUuid)).thenReturn(Optional.of(ca));
        when(certificateContentRepository.findById(1L)).thenReturn(Optional.of(content));
        when(writer.insert(ca, false, true, TrustedCertificatePlatformState.PENDING)).thenReturn(row);
        when(platformTrustManager.create(any()))
                .thenReturn(new PlatformRecord("p1", null, null, TrustedCertificatePlatformState.PENDING, null));
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(row.getUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateUuids(List.of(certificateUuid.toString()));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = service.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage())
                    .isEqualTo("Platform trust was removed while the platform stored the certificate");
        });
        verify(platformTrustManager).delete("p1");
        verify(platformTrustManager).apply();
        verify(writer, never()).recordObserved(any(), any(), any(), any());
    }

    @Test
    void deletesWhatThePlatformStoredForV1_whenThePlatformPurposeIsRemovedWhileTheCreateIsInFlight() throws Exception {
        // given — a Remove lands between the create and its answer, so the row is no longer trusted for the platform
        X509Certificate generated = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=Platform CA " + UUID.randomUUID());
        X509CertificateEntity ca = aCertificate()
                .withUuid(UUID.randomUUID())
                .withSubjectType(CertificateSubjectType.ROOT_CA)
                .withNotAfter(new Date(System.currentTimeMillis() + 365L * 86_400_000L))
                .withCertificateContentId(1L)
                .build();
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(generated.getEncoded()));
        TrustedCertificateSync sync = new TrustedCertificateSync();
        sync.setInitialImportDone(true);
        TrustedCertificate row = new TrustedCertificate();
        row.setUuid(UUID.randomUUID());
        var x509Only = new CertificateTypeHandlerRegistry(List.of(new X509CertificateTypeHandler()));
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(trustedCertificateSyncRepository.findById(TrustedCertificateSync.SINGLETON_UUID))
                .thenReturn(Optional.of(sync));
        when(certificateTypeHandlerRegistry.detectCertificate(any()))
                .thenAnswer(call -> x509Only.detectCertificate(call.getArgument(0)));
        when(certificateRepository.findByFingerprint(any())).thenReturn(Optional.of(ca));
        when(certificateContentRepository.findById(1L)).thenReturn(Optional.of(content));
        when(writer.insert(ca, false, true, TrustedCertificatePlatformState.PENDING)).thenReturn(row);
        when(platformTrustManager.create(any()))
                .thenReturn(new PlatformRecord("p1", null, null, TrustedCertificatePlatformState.PENDING, null));
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(row.getUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());
        byte[] file = generated.getEncoded();

        // when
        ThrowingCallable create = () -> service.addPlatformTrust(file);

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessage("Platform trust was removed while the platform stored the certificate");
        verify(platformTrustManager).delete("p1");
        verify(platformTrustManager).apply();
        verify(writer, never()).recordObserved(any(), any(), any(), any());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static TrustedCertificate aTrustedRow(boolean validation, boolean platform) {
        X509CertificateEntity certificate = aCertificate()
                .withUuid(UUID.randomUUID())
                .withSubjectType(CertificateSubjectType.ROOT_CA)
                .withNotAfter(new Date(System.currentTimeMillis() + 365L * 86_400_000L))
                .build();
        TrustedCertificate row = new TrustedCertificate();
        row.setUuid(UUID.randomUUID());
        row.setCertificateUuid(certificate.getUuid());
        row.setCertificate(certificate);
        row.setValidation(validation);
        row.setPlatform(platform);
        row.setPlatformUuid("p1");
        row.setPlatformState(TrustedCertificatePlatformState.APPLIED);
        return row;
    }

    private static PlatformBundleCertificateDto aBundleCertificate(String subject, OffsetDateTime notAfter) {
        PlatformBundleCertificateDto certificate = new PlatformBundleCertificateDto();
        certificate.setSubject(subject);
        certificate.setNotBefore(notAfter.minusYears(1));
        certificate.setNotAfter(notAfter);
        return certificate;
    }
}
