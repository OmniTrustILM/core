package com.otilm.core.service.scep.impl;

import com.otilm.api.exception.ScepException;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.IssuedLeafValidation;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.handler.CertificateValidationStatusPoller;
import com.otilm.core.service.handler.InventoryIssuerPathFinder;
import com.otilm.core.service.scep.message.ScepRequest;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.util.PkiFixtures;
import java.lang.reflect.UndeclaredThrowableException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.test.util.ReflectionTestUtils;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link ScepServiceImpl#checkCertificateValidity}.
 *
 * <p>
 * NOT_CHECKED is a transient state only for the freshly-issued end-entity certificate (tolerateNotChecked=true): its
 * status is resolved through {@link CertificateValidationStatusPoller} and NOT_CHECKED is accepted if it never
 * resolves. CA / issuer certs (tolerateNotChecked=false) are never waited on and must already be VALID/EXPIRING.
 * </p>
 */
class ScepServiceImplValidationStatusTest {

    private ScepServiceImpl service;
    private CertificateValidationStatusPoller validationStatusPoller;

    @BeforeEach
    void setUp() {
        service = new ScepServiceImpl();
        validationStatusPoller = mock(CertificateValidationStatusPoller.class);
        service.setValidationStatusPoller(validationStatusPoller);
    }

    @Test
    void acceptsLeaf_whenResolveOrKeepReturnsValid() {
        CertificateDetail dto = certificateDto(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(dto)).thenReturn(CertificateValidationStatus.VALID);

        assertThatCode(() -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", dto, true))
                .doesNotThrowAnyException();
    }

    @Test
    void acceptsLeaf_whenResolveOrKeepReturnsExpiring() {
        CertificateDetail dto = certificateDto(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(dto)).thenReturn(CertificateValidationStatus.EXPIRING);

        assertThatCode(() -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", dto, true))
                .doesNotThrowAnyException();
    }

    @Test
    void acceptsLeaf_whenResolveOrKeepReturnsNotChecked() {
        // NOT_CHECKED is a transient state, not a verdict (issue #1834): even if the poller
        // cannot resolve it within the budget, an issuance that already succeeded must not fail.
        CertificateDetail dto = certificateDto(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(dto)).thenReturn(CertificateValidationStatus.NOT_CHECKED);

        assertThatCode(() -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", dto, true))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsLeaf_whenResolveOrKeepReturnsInvalid() {
        CertificateDetail dto = certificateDto(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(dto)).thenReturn(CertificateValidationStatus.INVALID);

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", dto, true))
                .isInstanceOf(UndeclaredThrowableException.class)
                .cause()
                .isInstanceOf(ScepException.class)
                .hasMessageContaining("Status: Invalid");
    }

    @ParameterizedTest
    @EnumSource(value = CertificateValidationStatus.class, names = {"VALID", "EXPIRING"})
    void returnsCurrentStatus_whenLeafRecoversBeforeDelivery(CertificateValidationStatus recovered) {
        // given
        CertificateDetail leaf = certificateDto(CertificateValidationStatus.FAILED);
        CertificateRepository repository = mock(CertificateRepository.class);
        when(repository.findIssuedLeafValidation(eq(UUID.fromString(leaf.getUuid())), any()))
                .thenReturn(Optional.of(new IssuedLeafValidation(recovered, null)));
        CertificateValidationStatusPoller poller = new CertificateValidationStatusPoller();
        poller.setCertificateRepository(repository);
        service.setValidationStatusPoller(poller);

        // when
        CertificateValidationStatus status = ReflectionTestUtils
                .invokeMethod(service, "checkCertificateValidity", leaf, true);

        // then
        assertThat(status).isEqualTo(recovered);
    }

    @ParameterizedTest
    @CsvSource({"false, false, 1", "true, false, 2", "false, true, 3", "true, true, 3"})
    void sendsSelectedIssuers_whenOnlyLeafRevocationFailed(boolean includeCa, boolean includeChain, int size)
            throws Exception {
        // given
        ScepProfile profile = new ScepProfile();
        profile.setIncludeCaCertificate(includeCa);
        profile.setIncludeCaCertificateChain(includeChain);
        ReflectionTestUtils.setField(service, "scepProfile", profile);
        PkiFixtures.Ca root = PkiFixtures.rootCa("CN=SCEP root");
        PkiFixtures.Ca issuer = PkiFixtures.intermediateCa(root, "CN=SCEP issuer");
        X509Certificate issued = PkiFixtures.clientCertificate(issuer);
        Certificate leaf = buildStoredCertificate(issued);
        service.setCertificateService(mock(CertificateInternalService.class));
        when(validationStatusPoller.resolveOrKeep(any(CertificateDetail.class)))
                .thenReturn(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveFailedLeafForDelivery(leaf.getUuid()))
                .thenReturn(Optional.of(CertificateValidationStatus.FAILED));
        InventoryIssuerPathFinder finder = mock(InventoryIssuerPathFinder.class);
        when(finder.findCompleteIssuerPath(leaf))
                .thenReturn(List
                        .of(buildStoredCertificate(issuer.certificate()), buildStoredCertificate(root.certificate())));
        service.setIssuerPathFinder(finder);

        // when
        List<X509Certificate> chain = ReflectionTestUtils.invokeMethod(service, "getIssuedCertificateChain", leaf);

        // then
        assertThat(chain)
                .containsExactlyElementsOf(List.of(issued, issuer.certificate(), root.certificate()).subList(0, size));
    }

    @Test
    void refusesCaInclusiveDelivery_whenCertificateAccessIsDenied() throws Exception {
        // given
        ScepProfile profile = new ScepProfile();
        profile.setIncludeCaCertificate(true);
        ReflectionTestUtils.setField(service, "scepProfile", profile);
        PkiFixtures.Ca root = PkiFixtures.rootCa("CN=SCEP root");
        Certificate leaf = buildStoredCertificate(PkiFixtures.clientCertificate(root));
        when(validationStatusPoller.resolveOrKeep(any(CertificateDetail.class)))
                .thenReturn(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveFailedLeafForDelivery(leaf.getUuid()))
                .thenReturn(Optional.of(CertificateValidationStatus.FAILED));
        InventoryIssuerPathFinder finder = mock(InventoryIssuerPathFinder.class);
        when(finder.findCompleteIssuerPath(leaf)).thenReturn(List.of(buildStoredCertificate(root.certificate())));
        service.setIssuerPathFinder(finder);
        CertificateInternalService certificates = mock(CertificateInternalService.class);
        when(certificates.getCertificateEntity(argThat(id -> leaf.getUuid().equals(id.getValue()))))
                .thenThrow(new AccessDeniedException("Denied"));
        service.setCertificateService(certificates);

        // when
        ThrowingCallable deliver = () -> ReflectionTestUtils.invokeMethod(service, "getIssuedCertificateChain", leaf);

        // then
        assertThatThrownBy(deliver).isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void storesTransaction_whenIssuedCertificateDeliveryIsRefused() throws Exception {
        // given
        ReflectionTestUtils.setField(service, "scepProfile", new ScepProfile());
        ReflectionTestUtils.setField(service, "raProfile", buildRaProfile());
        ReflectionTestUtils.setField(service, "issueAttributes", List.of());
        X509Certificate issued = PkiFixtures.clientCertificate(PkiFixtures.rootCa("CN=SCEP root"));
        Certificate leaf = buildStoredCertificate(issued);
        ClientOperationInternalService clientOperations = mock(ClientOperationInternalService.class);
        ClientCertificateDataResponseDto issuance = new ClientCertificateDataResponseDto();
        issuance.setCertificateData(Base64.getEncoder().encodeToString(issued.getEncoded()));
        issuance.setUuid(leaf.getUuid().toString());
        when(clientOperations.issueCertificate(any(), any(), any(), any())).thenReturn(issuance);
        service.setClientOperationService(clientOperations);
        CertificateInternalService certificates = mock(CertificateInternalService.class);
        when(certificates.getCertificateEntity(argThat(id -> leaf.getUuid().equals(id.getValue())))).thenReturn(leaf);
        service.setCertificateService(certificates);
        when(validationStatusPoller.resolveOrKeep(any(CertificateDetail.class)))
                .thenReturn(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveFailedLeafForDelivery(leaf.getUuid()))
                .thenReturn(Optional.of(CertificateValidationStatus.FAILED));
        InventoryIssuerPathFinder finder = mock(InventoryIssuerPathFinder.class);
        when(finder.findCompleteIssuerPath(leaf)).thenReturn(List.of());
        service.setIssuerPathFinder(finder);
        ScepTransactionRepository transactions = mock(ScepTransactionRepository.class);
        service.setScepTransactionRepository(transactions);
        String retriedTransactionId = "retried-after-refusal";
        JcaPKCS10CertificationRequest csr = mock(JcaPKCS10CertificationRequest.class);
        when(csr.getEncoded()).thenReturn(new byte[]{1});
        ScepRequest request = mock(ScepRequest.class);
        when(request.getTransactionId()).thenReturn(retriedTransactionId);
        when(request.getPkcs10Request()).thenReturn(csr);

        // when
        ThrowingCallable issue = () -> ReflectionTestUtils
                .invokeMethod(service, "issueCertificate", request, null,
                        CertificateProtocolInfo.Scep(UUID.randomUUID()), null);

        // then
        assertThatThrownBy(issue)
                .isInstanceOf(UndeclaredThrowableException.class)
                .cause()
                .isInstanceOf(ScepException.class)
                .hasMessageContaining("no acceptable issuer chain");
        verify(transactions)
                .save(argThat(
                        (ScepTransaction transaction) -> retriedTransactionId.equals(transaction.getTransactionId())
                                && leaf.getUuid().equals(transaction.getCertificateUuid())));
    }

    @Test
    void rejectsLeaf_whenValidationFailsForAnotherReason() {
        // given
        CertificateDetail leaf = certificateDto(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(leaf)).thenReturn(CertificateValidationStatus.FAILED);

        // when
        ThrowingCallable deliver = () -> ReflectionTestUtils
                .invokeMethod(service, "checkCertificateValidity", leaf, true);

        // then
        assertThatThrownBy(deliver)
                .isInstanceOf(UndeclaredThrowableException.class)
                .cause()
                .isInstanceOf(ScepException.class)
                .hasMessageContaining("Status: Failed");
    }

    @Test
    void rejectsCaCertificate_whenValidationFailed() {
        // given
        CertificateDetail ca = certificateDto(CertificateValidationStatus.FAILED);

        // when
        ThrowingCallable check = () -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", ca, false);

        // then
        assertThatThrownBy(check)
                .isInstanceOf(UndeclaredThrowableException.class)
                .cause()
                .isInstanceOf(ScepException.class)
                .hasMessageContaining("Status: Failed");
        verifyNoInteractions(validationStatusPoller);
    }

    @Test
    void acceptsCaCertificate_whenValid_withoutWaiting() {
        CertificateDetail dto = certificateDto(CertificateValidationStatus.VALID);

        assertThatCode(() -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", dto, false))
                .doesNotThrowAnyException();

        verifyNoInteractions(validationStatusPoller);
    }

    @Test
    void rejectsCaCertificate_whenNotChecked() {
        // Security (PR #1839 review): the NOT_CHECKED tolerance is ONLY for the freshly-issued
        // leaf (tolerateNotChecked=false here). A CA / issuer cert that is still NOT_CHECKED
        // must be rejected, not waited on.
        CertificateDetail dto = certificateDto(CertificateValidationStatus.NOT_CHECKED);

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "checkCertificateValidity", dto, false))
                .isInstanceOf(UndeclaredThrowableException.class)
                .cause()
                .isInstanceOf(ScepException.class)
                .hasMessageContaining("Status: Not checked");

        verifyNoInteractions(validationStatusPoller);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Certificate buildStoredCertificate(X509Certificate certificate) throws Exception {
        String content = Base64.getEncoder().encodeToString(certificate.getEncoded());
        return aCertificate()
                .withUuid(UUID.randomUUID())
                .withCertificateContent(aCertificateContent().withContent(content).build())
                .build();
    }

    private static RaProfile buildRaProfile() {
        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setUuid(UUID.randomUUID());
        RaProfile raProfile = new RaProfile();
        raProfile.setUuid(UUID.randomUUID());
        raProfile.setAuthorityInstanceReference(authority);
        return raProfile;
    }

    private static CertificateDetail certificateDto(CertificateValidationStatus status) {
        CertificateDetail dto = new X509CertificateDetail();
        dto.setUuid(UUID.randomUUID().toString());
        dto.setFingerprint("aa:bb:cc");
        dto.setValidationStatus(status);
        return dto;
    }
}
