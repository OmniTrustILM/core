package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformSource;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.client.trustedcertificate.v2.PlatformBundleCertificateDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateApplyRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkItemDto;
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
import com.otilm.core.model.trust.InventoryTrustMatch;
import com.otilm.core.provisioning.ProvisioningApplyResponseDTO;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.trust.PlatformApplyResult;
import com.otilm.core.service.trust.PlatformRecord;
import com.otilm.core.service.trust.PlatformTrustEntry;
import com.otilm.core.service.trust.PlatformTrustManager;
import com.otilm.core.service.trust.PlatformTrustNotManagedException;
import com.otilm.core.service.trust.ProvisioningPlatformTrust;
import com.otilm.core.service.trust.ReconcileOutcome;
import com.otilm.core.service.trust.TrustedCertificateAuditor;
import com.otilm.core.service.trust.TrustedCertificateDeploymentTracker;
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
import java.util.Set;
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
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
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
    @Mock
    private TrustedCertificateDeploymentTracker deploymentTracker;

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
    void trustsTheBundleCertificateForThePlatformOnlyWithoutALink_whenItIsNotInTheInventory() {
        // given
        PlatformBundleCertificateDto notInInventory = aBundleCertificateWithFingerprint("aa01");
        stubDeploymentBundle(notInInventory);
        when(trustedCertificateRepository.findInventoryTrustByFingerprintIn(Set.of("aa01"))).thenReturn(List.of());

        // when
        TrustedCertificatePlatformDto platform = service.getPlatformTrust();

        // then
        assertThat(platform.getCertificates()).singleElement().satisfies(certificate -> {
            assertThat(certificate.getCertificateUuid()).isNull();
            assertThat(certificate.getPurposes()).containsExactly(TrustedCertificatePurpose.PLATFORM);
        });
    }

    @Test
    void linksTheInventoryCertificateTrustedForThePlatformOnly_whenTheInventoryCopyIsNotTrustedForValidation() {
        // given
        UUID inventoryCopy = UUID.randomUUID();
        stubDeploymentBundle(aBundleCertificateWithFingerprint("bb02"));
        when(trustedCertificateRepository.findInventoryTrustByFingerprintIn(Set.of("bb02")))
                .thenReturn(List.of(new InventoryTrustMatch("bb02", inventoryCopy, false)));

        // when
        TrustedCertificatePlatformDto platform = service.getPlatformTrust();

        // then
        assertThat(platform.getCertificates()).singleElement().satisfies(certificate -> {
            assertThat(certificate.getCertificateUuid()).isEqualTo(inventoryCopy.toString());
            assertThat(certificate.getPurposes()).containsExactly(TrustedCertificatePurpose.PLATFORM);
        });
    }

    @Test
    void addsTheValidationPurpose_whenTheInventoryCopyIsTrustedForValidation() {
        // given
        UUID validationTrustedCopy = UUID.randomUUID();
        stubDeploymentBundle(aBundleCertificateWithFingerprint("cc03"));
        when(trustedCertificateRepository.findInventoryTrustByFingerprintIn(Set.of("cc03")))
                .thenReturn(List.of(new InventoryTrustMatch("cc03", validationTrustedCopy, true)));

        // when
        TrustedCertificatePlatformDto platform = service.getPlatformTrust();

        // then
        assertThat(platform.getCertificates()).singleElement().satisfies(certificate -> {
            assertThat(certificate.getCertificateUuid()).isEqualTo(validationTrustedCopy.toString());
            assertThat(certificate.getPurposes())
                    .containsExactlyInAnyOrder(TrustedCertificatePurpose.PLATFORM,
                            TrustedCertificatePurpose.VALIDATION);
        });
    }

    @Test
    void linksEachBundleCertificateToItsOwnInventoryCopy_whenTheBundleHasSeveralCertificates() {
        // given
        var platformOnlyFingerprint = "ff06";
        var notInInventoryFingerprint = "aa07";
        var validationTrustedFingerprint = "bb08";
        UUID platformOnlyCopy = UUID.randomUUID();
        UUID validationTrustedCopy = UUID.randomUUID();
        stubDeploymentBundle(aBundleCertificateWithFingerprint(platformOnlyFingerprint),
                aBundleCertificateWithFingerprint(notInInventoryFingerprint),
                aBundleCertificateWithFingerprint(validationTrustedFingerprint));
        // matches arrive in another order than the bundle's, so pairing by position would fail
        when(trustedCertificateRepository
                .findInventoryTrustByFingerprintIn(
                        Set.of(platformOnlyFingerprint, notInInventoryFingerprint, validationTrustedFingerprint)))
                .thenReturn(List
                        .of(new InventoryTrustMatch(validationTrustedFingerprint, validationTrustedCopy, true),
                                new InventoryTrustMatch(platformOnlyFingerprint, platformOnlyCopy, false)));

        // when
        TrustedCertificatePlatformDto platform = service.getPlatformTrust();

        // then
        assertThat(platform.getCertificates())
                .extracting(PlatformBundleCertificateDto::getFingerprint,
                        PlatformBundleCertificateDto::getCertificateUuid, PlatformBundleCertificateDto::getPurposes)
                .containsExactly(
                        tuple(platformOnlyFingerprint, platformOnlyCopy.toString(),
                                Set.of(TrustedCertificatePurpose.PLATFORM)),
                        tuple(notInInventoryFingerprint, null, Set.of(TrustedCertificatePurpose.PLATFORM)),
                        tuple(validationTrustedFingerprint, validationTrustedCopy.toString(),
                                Set.of(TrustedCertificatePurpose.VALIDATION, TrustedCertificatePurpose.PLATFORM)));
    }

    @Test
    void readsTheInventoryOnceForTheWholeBundle_whenTheBundleHasSeveralCertificates() {
        // given
        stubDeploymentBundle(aBundleCertificateWithFingerprint("dd04"), aBundleCertificateWithFingerprint("ee05"));

        // when
        service.getPlatformTrust();

        // then
        verify(trustedCertificateRepository).findInventoryTrustByFingerprintIn(Set.of("dd04", "ee05"));
        verifyNoMoreInteractions(trustedCertificateRepository);
    }

    @Test
    void readsNoInventory_whenTheBundleIsEmpty() {
        // given
        stubDeploymentBundle();

        // when
        service.getPlatformTrust();

        // then
        verifyNoInteractions(trustedCertificateRepository);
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
        when(writer.setPurposes(bothPurposes.getUuid(), true, false))
                .thenReturn(Optional.of(new TrustedCertificateWriter.PendingRemoval("p1")));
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
    void deletesTheLockedRowsEntry_whenAnAddRestoredThePlatformPurposeAfterTheUpdateReadTheRow() {
        // given — Update read the row with no purpose and its removal of p0 pending; an Add then restored the platform
        // purpose and stored the certificate as p1 before the Update's write dropped it again
        when(platformTrustManager.isManaged()).thenReturn(true);
        TrustedCertificate stale = aTrustedRow(false, false);
        stale.setPlatformRemovalPending(true);
        stale.setPlatformUuid("p0");
        when(trustedCertificateRepository.findWithCertificateByUuid(stale.getUuid())).thenReturn(Optional.of(stale));
        when(writer.setPurposes(stale.getUuid(), true, false))
                .thenReturn(Optional.of(new TrustedCertificateWriter.PendingRemoval("p1")));
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());
        TrustedCertificateUpdateRequestDto request = new TrustedCertificateUpdateRequestDto();
        request.setUuids(List.of(stale.getUuid().toString()));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        service.updateTrustedCertificates(request);

        // then
        verify(platformTrustManager).delete("p1");
        verify(platformTrustManager, never()).delete("p0");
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
        verify(writer).removeAllTrust(platformOnly.getUuid(), false);
        verify(platformTrustManager, never()).delete(any());
    }

    @Test
    void reportsALocallySettledRemovalAsDone_whenTheApplyOfAnotherItemFails() {
        // given — a failed removal without a platform uuid the platform no longer lists, and a stored row whose apply
        // then fails; the comparison before Re-apply changes neither
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(reconciler.reconcile()).thenReturn(ReconcileOutcome.reconciled(0, 0, 0, 0));
        TrustedCertificate settledLocally = aTrustedRow(false, false);
        settledLocally.setPlatformRemovalPending(true);
        settledLocally.setPlatformUuid(null);
        settledLocally.setPlatformState(TrustedCertificatePlatformState.REMOVAL_FAILED);
        TrustedCertificate stored = aTrustedRow(false, true);
        when(trustedCertificateRepository.findWithCertificateByUuid(settledLocally.getUuid()))
                .thenReturn(Optional.of(settledLocally));
        when(trustedCertificateRepository.findWithCertificateByUuid(stored.getUuid())).thenReturn(Optional.of(stored));
        when(platformTrustManager.list()).thenReturn(List.of());
        when(platformTrustManager.apply()).thenThrow(new ProvisioningException("unreachable"));
        TrustedCertificateApplyRequestDto request = new TrustedCertificateApplyRequestDto();
        request.setUuids(List.of(settledLocally.getUuid().toString(), stored.getUuid().toString()));

        // when
        TrustedCertificateBulkResultDto result = service.applyTrustedCertificates(request);

        // then
        assertThat(result.getItems())
                .extracting(TrustedCertificateBulkItemDto::getReference, TrustedCertificateBulkItemDto::isSuccess)
                .containsExactly(tuple(settledLocally.getUuid().toString(), true),
                        tuple(stored.getUuid().toString(), false));
        verify(writer).settleConfirmedRemoval(settledLocally.getUuid());
    }

    @Test
    void namesNoTrustedCertificate_whenReapplyEndsARemovalByDeletingTheRow() {
        // given — a failed removal without a platform uuid the platform no longer lists, whose row the settlement
        // deletes; the comparison before Re-apply leaves it
        TrustedCertificate removal = stubFailedRemovalLeftByComparison(false);
        when(trustedCertificateRepository.existsById(removal.getUuid())).thenReturn(false);
        TrustedCertificateApplyRequestDto request = new TrustedCertificateApplyRequestDto();
        request.setUuids(List.of(removal.getUuid().toString()));

        // when
        TrustedCertificateBulkResultDto result = service.applyTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getUuid()).isNull();
        });
    }

    @Test
    void namesTheKeptRow_whenReapplyEndsARemovalOfARowThatKeepsValidation() {
        // given — a failed platform removal of a row kept for validation, which the platform no longer lists
        TrustedCertificate keptForValidation = stubFailedRemovalLeftByComparison(true);
        when(trustedCertificateRepository.existsById(keptForValidation.getUuid())).thenReturn(true);
        TrustedCertificateApplyRequestDto request = new TrustedCertificateApplyRequestDto();
        request.setUuids(List.of(keptForValidation.getUuid().toString()));

        // when
        TrustedCertificateBulkResultDto result = service.applyTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getUuid()).isEqualTo(keptForValidation.getUuid().toString());
        });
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
    void listsNoPlatformTrustForV1_whenPlatformTrustIsNotManaged() {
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
                .hasMessageContaining("Platform trust is not managed in this deployment");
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
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(add.trustUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());

        // when
        TrustedCertificateBulkResultDto result = service.addTrustedCertificates(add.request());

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage())
                    .isEqualTo("Platform trust was removed while the platform stored the certificate");
        });
        verify(platformTrustManager).delete("p1");
        verify(platformTrustManager).apply();
        verify(writer, never()).recordObserved(any(), any(), any(), any());
        verify(writer, never()).keepRemovalToRetry(any(), any(), any(), any());
    }

    @Test
    void keepsARemovalToRetry_whenTheDeleteOfWhatThePlatformStoredFails() {
        // given — the platform refuses the delete that would undo a create a Remove overtook
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(add.trustUuid(), "p1")).thenReturn(false);
        doThrow(new ProvisioningException("unreachable")).when(platformTrustManager).delete("p1");

        // when
        TrustedCertificateBulkResultDto result = service.addTrustedCertificates(add.request());

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage())
                    .isEqualTo("Platform trust was removed while the platform stored the "
                            + "certificate, which the platform still holds until Re-apply removes it");
        });
        verify(writer)
                .keepRemovalToRetry(eq(add.certificateUuid()), eq("p1"), eq("The platform removal failed"), any());
    }

    @Test
    void keepsARemovalToRetry_whenTheApplyAfterTheDeleteOfWhatThePlatformStoredFails() {
        // given — the delete is accepted, but the apply that would carry it out fails
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(add.trustUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply()).thenThrow(new ProvisioningException("unreachable"));

        // when
        TrustedCertificateBulkResultDto result = service.addTrustedCertificates(add.request());

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage())
                    .isEqualTo("Platform trust was removed while the platform stored the "
                            + "certificate, which the platform still holds until Re-apply removes it");
        });
        verify(writer)
                .keepRemovalToRetry(eq(add.certificateUuid()), eq("p1"), eq("The platform removal failed"), any());
    }

    @Test
    void recordsWhatThePlatformStoredOnlyWhileTrustedForIt_whenTheCreateAndApplyAreAnswered() {
        // given — a Remove may mark the removal failed between these writes, which must then leave it as it is
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(add.trustUuid(), "p1")).thenReturn(true);
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.notSupported());

        // when
        service.addTrustedCertificates(add.request());

        // then
        verify(writer)
                .recordObservedIfIntentUnchanged(eq(add.trustUuid()), eq(true), eq(false),
                        eq(TrustedCertificatePlatformState.PENDING), isNull(), any());
        verify(writer)
                .recordObservedIfIntentUnchanged(eq(add.trustUuid()), eq(true), eq(false),
                        eq(TrustedCertificatePlatformState.UNKNOWN), eq(ProvisioningPlatformTrust.NO_STATE_MESSAGE),
                        any());
        verify(writer, never()).recordObserved(any(), any(), any(), any());
    }

    @Test
    void keepsARemovalToRetry_whenTheCreateFailsAfterARemoveDroppedThePlatformPurpose() {
        // given — the create's answer is lost while a Remove ends the trust, so the platform may hold the certificate
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(platformTrustManager.create(any())).thenThrow(new ProvisioningException("timed out"));
        when(writer
                .recordObservedIfIntentUnchanged(eq(add.trustUuid()), eq(true), eq(false),
                        eq(TrustedCertificatePlatformState.FAILED), eq("The platform refused the certificate"), any()))
                .thenReturn(false);

        // when
        TrustedCertificateBulkResultDto result = service.addTrustedCertificates(add.request());

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage())
                    .isEqualTo("Platform trust was removed while the platform stored the certificate");
        });
        verify(writer)
                .keepRemovalToRetry(eq(add.certificateUuid()), isNull(), eq("The platform removal failed"), any());
        verify(writer, never()).recordObserved(any(), any(), any(), any());
    }

    @Test
    void recordsTheRefusal_whenTheCreateFailsForARowStillTrustedForThePlatform() {
        // given
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(platformTrustManager.create(any())).thenThrow(new ProvisioningException("refused"));
        when(writer
                .recordObservedIfIntentUnchanged(eq(add.trustUuid()), eq(true), eq(false),
                        eq(TrustedCertificatePlatformState.FAILED), eq("The platform refused the certificate"), any()))
                .thenReturn(true);

        // when
        TrustedCertificateBulkResultDto result = service.addTrustedCertificates(add.request());

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getMessage()).isEqualTo("The platform refused the certificate");
        });
        verify(writer, never()).keepRemovalToRetry(any(), any(), any(), any());
        verify(writer, never()).recordObserved(any(), any(), any(), any());
    }

    @Test
    void sendsTheDeleteForTheLockedRowsEntry_whenAnUpdateReTrustedAPendingRemoval() {
        // given — Remove read the row pending removal under p0; an update re-trusted it under p1 before the lock
        TrustedCertificate stale = aTrustedRow(false, true);
        stale.setPlatform(false);
        stale.setPlatformRemovalPending(true);
        stale.setPlatformUuid("p0");
        stale.setPlatformState(TrustedCertificatePlatformState.REMOVING);
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(trustedCertificateRepository.findWithCertificateByUuid(stale.getUuid())).thenReturn(Optional.of(stale));
        when(writer.removeAllTrust(stale.getUuid(), true))
                .thenReturn(Optional.of(new TrustedCertificateWriter.PendingRemoval("p1")));
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(stale.getUuid().toString()));

        // when
        service.removeTrustedCertificates(request);

        // then
        verify(platformTrustManager).delete("p1");
        verify(platformTrustManager, never()).delete("p0");
    }

    @Test
    void resendsTheDelete_whenRemovingARowWhoseRemovalIsAlreadyPending() {
        // given — an earlier Remove committed the removal under p0 but stopped before its delete went out
        TrustedCertificate pending = aTrustedRow(false, true);
        pending.setPlatform(false);
        pending.setPlatformRemovalPending(true);
        pending.setPlatformUuid("p0");
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(trustedCertificateRepository.findWithCertificateByUuid(pending.getUuid()))
                .thenReturn(Optional.of(pending));
        when(writer.removeAllTrust(pending.getUuid(), true))
                .thenReturn(Optional.of(new TrustedCertificateWriter.PendingRemoval("p0")));
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(pending.getUuid().toString()));

        // when
        service.removeTrustedCertificates(request);

        // then
        verify(platformTrustManager).delete("p0");
    }

    @Test
    void tracksTheWithdrawalAsARemoval_whenTheApplyStartsADeployment() {
        // given — the delete undoing a create a Remove overtook is accepted, and the apply starts a deployment
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(add.trustUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply())
                .thenReturn(PlatformApplyResult.deploying(new ProvisioningApplyResponseDTO(4512, "v7")));

        // when
        service.addTrustedCertificates(add.request());

        // then
        verify(writer)
                .keepPendingRemoval(eq(add.certificateUuid()), eq("p1"), eq(TrustedCertificatePlatformState.REMOVING),
                        isNull(), any());
    }

    @Test
    void tracksTheWithdrawalAsARemoval_whenRecordingTheDeploymentFails() {
        // given — the apply starts a deployment, but the deployment's own record cannot be written
        PlatformAdd add = stubPlatformAddUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(add.trustUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply())
                .thenReturn(PlatformApplyResult.deploying(new ProvisioningApplyResponseDTO(4512, "v7")));
        doThrow(new IllegalStateException("database unavailable")).when(deploymentTracker).started(any(), any());

        // when
        ThrowingCallable adding = () -> service.addTrustedCertificates(add.request());

        // then
        assertThatThrownBy(adding).isInstanceOf(IllegalStateException.class);
        verify(writer)
                .keepPendingRemoval(eq(add.certificateUuid()), eq("p1"), eq(TrustedCertificatePlatformState.REMOVING),
                        isNull(), any());
    }

    @Test
    void endsTheRemovalUnderTheRowLock_whenThePlatformHoldsNothing() {
        // given — the row has no platform uuid, so Remove lists the platform, which holds nothing for it
        TrustedCertificate row = aTrustedRow(false, true);
        row.setPlatformUuid(null);
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(trustedCertificateRepository.findWithCertificateByUuid(row.getUuid())).thenReturn(Optional.of(row));
        when(writer.removeAllTrust(row.getUuid(), true))
                .thenReturn(Optional.of(new TrustedCertificateWriter.PendingRemoval(null)));
        when(platformTrustManager.list()).thenReturn(List.of());
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(row.getUuid().toString()));

        // when
        service.removeTrustedCertificates(request);

        // then
        verify(writer).settleConfirmedRemoval(row.getUuid());
        verify(writer, never()).delete(row.getUuid());
    }

    @Test
    void deletesWhatThePlatformStoredForV1_whenThePlatformPurposeIsRemovedWhileTheCreateIsInFlight() throws Exception {
        // given — a Remove lands between the create and its answer, so the row is no longer trusted for the platform
        V1Create v1 = stubV1CreateUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(v1.trustUuid(), "p1")).thenReturn(false);
        when(platformTrustManager.apply()).thenReturn(PlatformApplyResult.nothingToApply());

        // when
        ThrowingCallable create = () -> service.addPlatformTrust(v1.file());

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Platform trust was removed while the platform stored the certificate");
        verify(platformTrustManager).delete("p1");
        verify(platformTrustManager).apply();
        verify(writer, never()).recordObserved(any(), any(), any(), any());
    }

    @Test
    void keepsARemovalToRetryForV1_whenTheDeleteOfWhatThePlatformStoredFails() throws Exception {
        // given — the platform refuses the delete that would undo a v1 create a Remove overtook
        V1Create v1 = stubV1CreateUpToTheCreate();
        when(writer.recordPlatformUuidWhileTrustedForThePlatform(v1.trustUuid(), "p1")).thenReturn(false);
        doThrow(new ProvisioningException("unreachable")).when(platformTrustManager).delete("p1");

        // when
        ThrowingCallable create = () -> service.addPlatformTrust(v1.file());

        // then
        assertThatThrownBy(create).isInstanceOf(ValidationException.class);
        verify(writer).keepRemovalToRetry(eq(v1.certificateUuid()), eq("p1"), eq("The platform removal failed"), any());
    }

    @Test
    void withdrawsOnlyThePlatformPurpose_whenThePlatformRefusesTheV1Create() throws Exception {
        // given — another request may have added validation to the row while the create was in flight
        V1Create v1 = stubV1CreateUpToTheCreate();
        when(platformTrustManager.create(any())).thenThrow(new ProvisioningException("refused"));

        // when
        ThrowingCallable create = () -> service.addPlatformTrust(v1.file());

        // then
        assertThatThrownBy(create).isInstanceOf(ProvisioningException.class);
        verify(writer).dropPurposes(v1.trustUuid(), false, true);
        verify(writer).settleConfirmedRemoval(v1.trustUuid());
        verify(writer, never()).delete(v1.trustUuid());
    }

    @Test
    void settlesTheValidationRow_whenThePlatformRefusesItsV1Create() throws Exception {
        // given — a validation-only row gains the platform purpose; another request may drop validation while the
        // create is in flight, so taking the purpose back has to delete a row left without any
        V1Create v1 = stubV1CreateUpToTheCreate();
        TrustedCertificate validationRow = aTrustedRow(true, false);
        validationRow.setCertificateUuid(v1.certificateUuid());
        when(trustedCertificateRepository.findByCertificateUuid(v1.certificateUuid()))
                .thenReturn(Optional.of(validationRow));
        when(platformTrustManager.create(any())).thenThrow(new ProvisioningException("refused"));

        // when
        ThrowingCallable create = () -> service.addPlatformTrust(v1.file());

        // then
        assertThatThrownBy(create).isInstanceOf(ProvisioningException.class);
        verify(writer).dropPurposes(validationRow.getUuid(), false, true);
        verify(writer).settleConfirmedRemoval(validationRow.getUuid());
        verify(writer, never()).clearRemovalPending(any());
    }

    @Test
    void namesTheRow_whenAnAddRestoredItWhileRemoveReadThePlatform() {
        // given — the platform holds nothing for the row, and the settlement leaves it because an Add restored it
        TrustedCertificate restoredMeanwhile = aTrustedRow(false, true);
        restoredMeanwhile.setPlatformUuid(null);
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(trustedCertificateRepository.findWithCertificateByUuid(restoredMeanwhile.getUuid()))
                .thenReturn(Optional.of(restoredMeanwhile));
        when(writer.removeAllTrust(restoredMeanwhile.getUuid(), true))
                .thenReturn(Optional.of(new TrustedCertificateWriter.PendingRemoval(null)));
        when(platformTrustManager.list()).thenReturn(List.of());
        when(trustedCertificateRepository.existsById(restoredMeanwhile.getUuid())).thenReturn(true);
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(restoredMeanwhile.getUuid().toString()));

        // when
        TrustedCertificateBulkResultDto result = service.removeTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getUuid()).isEqualTo(restoredMeanwhile.getUuid().toString());
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Stubs an Add for the platform of one inventory CA up to its create, which the platform answers with "p1". */
    private PlatformAdd stubPlatformAddUpToTheCreate() {
        UUID certificateUuid = UUID.randomUUID();
        X509CertificateEntity ca = aCertificate()
                .withUuid(certificateUuid)
                .withSubjectType(CertificateSubjectType.ROOT_CA)
                .withNotAfter(new Date(System.currentTimeMillis() + 365L * 86_400_000L))
                .withCertificateContentId(1L)
                .build();
        CertificateContent content = aCertificateContent()
                .withContent(Base64.getEncoder().encodeToString(new byte[]{0x30, 0x00}))
                .build();
        TrustedCertificate row = new TrustedCertificate();
        row.setUuid(UUID.randomUUID());
        row.setCertificateUuid(certificateUuid);
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(certificateRepository.findByUuid(certificateUuid)).thenReturn(Optional.of(ca));
        when(certificateContentRepository.findById(1L)).thenReturn(Optional.of(content));
        when(writer.insert(ca, false, true, TrustedCertificatePlatformState.PENDING)).thenReturn(row);
        lenient()
                .when(platformTrustManager.create(any()))
                .thenReturn(new PlatformRecord("p1", null, null, TrustedCertificatePlatformState.PENDING, null));
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateUuids(List.of(certificateUuid.toString()));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.PLATFORM));
        return new PlatformAdd(request, certificateUuid, row.getUuid());
    }

    /** Stubs a v1 create of a new platform CA up to its create, which the platform answers with "p1". */
    private V1Create stubV1CreateUpToTheCreate() throws Exception {
        X509Certificate generated = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=Platform CA " + UUID.randomUUID());
        X509CertificateEntity ca = aCertificate()
                .withUuid(UUID.randomUUID())
                .withSubjectType(CertificateSubjectType.ROOT_CA)
                .withNotAfter(new Date(System.currentTimeMillis() + 365L * 86_400_000L))
                .withCertificateContentId(1L)
                .build();
        CertificateContent content = aCertificateContent()
                .withContent(Base64.getEncoder().encodeToString(generated.getEncoded()))
                .build();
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
        // a test that gives the certificate a trust row already has nothing inserted
        lenient().when(writer.insert(ca, false, true, TrustedCertificatePlatformState.PENDING)).thenReturn(row);
        lenient()
                .when(platformTrustManager.create(any()))
                .thenReturn(new PlatformRecord("p1", null, null, TrustedCertificatePlatformState.PENDING, null));
        return new V1Create(generated.getEncoded(), ca.getUuid(), row.getUuid());
    }

    private record V1Create(byte[] file, UUID certificateUuid, UUID trustUuid) {
    }

    private record PlatformAdd(TrustedCertificateAddRequestDto request, UUID certificateUuid, UUID trustUuid) {
    }

    /**
     * Stubs a failed platform removal without a platform uuid, which the platform no longer lists and the comparison
     * before Re-apply leaves as it is.
     */
    private TrustedCertificate stubFailedRemovalLeftByComparison(boolean validation) {
        when(platformTrustManager.isManaged()).thenReturn(true);
        when(reconciler.reconcile()).thenReturn(ReconcileOutcome.reconciled(0, 0, 0, 0));
        TrustedCertificate removal = aTrustedRow(validation, false);
        removal.setPlatformRemovalPending(true);
        removal.setPlatformUuid(null);
        removal.setPlatformState(TrustedCertificatePlatformState.REMOVAL_FAILED);
        when(trustedCertificateRepository.findWithCertificateByUuid(removal.getUuid()))
                .thenReturn(Optional.of(removal));
        when(platformTrustManager.list()).thenReturn(List.of());
        return removal;
    }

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

    private static PlatformBundleCertificateDto aBundleCertificateWithFingerprint(String fingerprint) {
        PlatformBundleCertificateDto certificate = aBundleCertificate("CN=" + fingerprint,
                OffsetDateTime.now(ZoneOffset.UTC).plusYears(1));
        certificate.setFingerprint(fingerprint);
        return certificate;
    }

    private void stubDeploymentBundle(PlatformBundleCertificateDto... certificates) {
        when(platformTrustManager.isManaged()).thenReturn(false);
        when(platformTrustManager.source()).thenReturn(TrustedCertificatePlatformSource.DEPLOYMENT);
        when(platformTrustManager.bundle()).thenReturn(List.of(certificates));
    }
}
