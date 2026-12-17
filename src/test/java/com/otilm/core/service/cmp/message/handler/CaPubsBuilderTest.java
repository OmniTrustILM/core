package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.handler.CertificateValidationStatusPoller;
import com.otilm.core.util.PkiFixtures;
import java.security.cert.CertificateEncodingException;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CMPCertificate;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CaPubsBuilder}.
 *
 * <p>
 * A certificate can be genuinely ISSUED while its CertificateValidationStatus is still NOT_CHECKED — validation is
 * advanced asynchronously (event-driven after issuance, hourly batch as fallback). NOT_CHECKED is a transient state,
 * not a verdict: it waits briefly for the in-flight validation to land (so a definitively bad status is still caught)
 * and accepts NOT_CHECKED if it doesn't — the response must reflect issuance success, never fail on validation
 * progress.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
class CaPubsBuilderTest {

    private static final String SELF_SIGNED_CERT_BASE64 = generateSelfSignedCertBase64();
    private static final DEROctetString TID = new DEROctetString(new byte[]{1, 2, 3, 4});

    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private CertificateValidationStatusPoller validationStatusPoller;
    private CaPubsBuilder caPubsBuilder;

    @BeforeEach
    void wireBuilder() {
        caPubsBuilder = new CaPubsBuilder();
        caPubsBuilder.setCertificateService(certificateService);
        caPubsBuilder.setValidationStatusPoller(validationStatusPoller);
    }

    @Test
    void acceptsLeaf_whenResolveOrKeepReturnsValid() throws Exception {
        // given — the leaf's status may be VALID already, or NOT_CHECKED that resolves during the wait
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.NOT_CHECKED))
                .thenReturn(CertificateValidationStatus.VALID);
        stubIssuers(buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(1);
    }

    @Test
    void acceptsLeaf_whenResolveOrKeepReturnsNotChecked() throws Exception {
        // given — NOT_CHECKED is a transient state for the freshly-issued leaf, not a verdict: if the poller cannot
        // resolve it within the budget, the leaf still passes
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.NOT_CHECKED))
                .thenReturn(CertificateValidationStatus.NOT_CHECKED);
        stubIssuers(buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(1);
    }

    @Test
    void rejectsLeaf_whenResolveOrKeepReturnsInvalid() {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.NOT_CHECKED))
                .thenReturn(CertificateValidationStatus.INVALID);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("Status: Invalid");
        verifyNoInteractions(certificateService);
    }

    @Test
    void rejectsNonLeafCaCertificate_whenNotChecked() throws Exception {
        // given — security: the NOT_CHECKED tolerance is ONLY for the freshly-issued leaf. A CA / issuer cert in the
        // chain that is still NOT_CHECKED must be rejected, not waited on and advertised
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        stubIssuers(buildCertificateDto(CertificateValidationStatus.NOT_CHECKED));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("Status: Not checked");
        verify(validationStatusPoller).resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID);
        verifyNoMoreInteractions(validationStatusPoller);
    }

    @Test
    void returnsNoCaPubs_whenTheChainCannotBeFound() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        when(certificateService.getIssuerChainFromInventory(any(SecuredUUID.class)))
                .thenThrow(new NotFoundException("chain not found"));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).isEmpty();
    }

    @Test
    void sendsEveryIssuer_whenTheChainHasSeveral() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        stubIssuers(buildCertificateDto(CertificateValidationStatus.VALID),
                buildCertificateDto(CertificateValidationStatus.EXPIRING));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(2);
    }

    @Test
    void readsTheIssuers_afterWaitingForTheIssuedCertificatesValidation() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.NOT_CHECKED))
                .thenReturn(CertificateValidationStatus.VALID);
        stubIssuers(buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        InOrder order = inOrder(validationStatusPoller, certificateService);
        order.verify(validationStatusPoller).resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.NOT_CHECKED);
        order.verify(certificateService).getIssuerChainFromInventory(any(SecuredUUID.class));
    }

    @Test
    void rejects_whenACertificateOfTheChainCannotBeParsed() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail unparsableCa = buildCertificateDto(CertificateValidationStatus.VALID);
        unparsableCa.setCertificateContent(Base64.getEncoder().encodeToString("not a certificate".getBytes()));
        stubIssuers(unparsableCa);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("Failed to parse");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void stubIssuers(CertificateDetail... issuers) throws NotFoundException {
        when(certificateService.getIssuerChainFromInventory(any(SecuredUUID.class))).thenReturn(List.of(issuers));
    }

    private static Certificate buildLeafCertificate(CertificateValidationStatus validationStatus) {
        return aCertificate()
                .withUuid(UUID.randomUUID())
                .withSerialNumber("01")
                .withValidationStatus(validationStatus)
                .build();
    }

    private static CertificateDetail buildCertificateDto(CertificateValidationStatus status) {
        CertificateDetail dto = new X509CertificateDetail();
        dto.setUuid(UUID.randomUUID().toString());
        dto.setFingerprint("aa:bb:cc");
        dto.setValidationStatus(status);
        dto.setCertificateContent(SELF_SIGNED_CERT_BASE64);
        return dto;
    }

    private static String generateSelfSignedCertBase64() {
        try {
            return Base64.getEncoder().encodeToString(PkiFixtures.selfSignedClientCertificate().getEncoded());
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException("test setup failed: cannot encode the fixture certificate", e);
        }
    }
}
