package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.handler.CertificateValidationStatusPoller;
import com.otilm.core.service.handler.InventoryIssuerPathFinder;
import com.otilm.core.util.PkiFixtures;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CMPCertificate;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.argThat;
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

    private static final PkiFixtures.Ca ROOT_CA = PkiFixtures.rootCa("CN=caPubs root");
    private static final String CA_CERT_BASE64 = encode(ROOT_CA.certificate());
    private static final X509Certificate LEAF = PkiFixtures.clientCertificate(ROOT_CA);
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

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void rejectsDelivery_whenInconclusiveLeafHasNoCompleteChain(boolean partial) throws Exception {
        // given
        PkiFixtures.Ca intermediate = PkiFixtures.intermediateCa(ROOT_CA, "CN=caPubs intermediate");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.FAILED,
                PkiFixtures.clientCertificate(intermediate));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.FAILED))
                .thenReturn(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveFailedLeafForDelivery(leaf.getUuid()))
                .thenReturn(Optional.of(CertificateValidationStatus.FAILED));
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.VALID);
        issuer.setCertificateContent(encode(intermediate.certificate()));
        when(certificateService
                .getCompleteIssuerChainFromInventory(argThat(id -> leaf.getUuid().equals(id.getValue()))))
                .thenReturn(partial ? List.of(issuer) : List.of());

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class);
    }

    @Test
    void rejectsFailedIssuer_whenLeafRevocationIsInconclusive() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.NOT_CHECKED);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.NOT_CHECKED))
                .thenReturn(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveFailedLeafForDelivery(leaf.getUuid()))
                .thenReturn(Optional.of(CertificateValidationStatus.FAILED));
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.FAILED);
        when(certificateService
                .getCompleteIssuerChainFromInventory(argThat(id -> leaf.getUuid().equals(id.getValue()))))
                .thenReturn(List.of(issuer));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining(issuer.getUuid())
                .hasMessageContaining("Status: Failed");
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

    @ParameterizedTest
    @EnumSource(value = CertificateValidationStatus.class, names = {"VALID", "EXPIRING"})
    void allowsMissingIssuers_whenLeafRecoveredBeforeDelivery(CertificateValidationStatus current) throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.FAILED))
                .thenReturn(CertificateValidationStatus.FAILED);
        when(validationStatusPoller.resolveFailedLeafForDelivery(leaf.getUuid())).thenReturn(Optional.of(current));
        stubIssuers();

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).isEmpty();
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
        PkiFixtures.Ca intermediate = PkiFixtures.intermediateCa(ROOT_CA, "CN=caPubs intermediate");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificate(intermediate));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail intermediateDto = buildCertificateDto(CertificateValidationStatus.VALID);
        intermediateDto.setCertificateContent(encode(intermediate.certificate()));
        stubIssuers(intermediateDto, buildCertificateDto(CertificateValidationStatus.EXPIRING));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(2);
    }

    @Test
    void readsTheIssuersAfterValidation_whenTheIssuedCertificateIsNotChecked() throws Exception {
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

    @Test
    void rejects_whenAnIssuerIsNotACaCertificate() throws Exception {
        // given — it may sign certificates, but its basic constraints do not make it a CA
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail notACa = buildCertificateDto(CertificateValidationStatus.VALID);
        notACa.setCertificateContent(encode(PkiFixtures.endEntityIssuer(ROOT_CA, "CN=not a CA").certificate()));
        stubIssuers(notACa);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("not a CA certificate");
    }

    @Test
    void rejects_whenAnIssuerIsACaThatMayNotSignCertificates() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail crlSigner = buildCertificateDto(CertificateValidationStatus.VALID);
        crlSigner.setCertificateContent(encode(PkiFixtures.crlSigningCa(ROOT_CA, "CN=CRL signer").certificate()));
        stubIssuers(crlSigner);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("not a CA certificate");
    }

    @Test
    void rejects_whenAnIssuerDidNotSignTheCertificateBeforeIt() throws Exception {
        // given — a stored link names a CA that did not sign the issued certificate
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail unrelatedCa = buildCertificateDto(CertificateValidationStatus.VALID);
        unrelatedCa.setCertificateContent(encode(PkiFixtures.rootCa("CN=unrelated root").certificate()));
        stubIssuers(unrelatedCa);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void rejects_whenAnIssuerHasTheIssuersNameButAnotherKey() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail impostor = buildCertificateDto(CertificateValidationStatus.VALID);
        impostor.setCertificateContent(encode(PkiFixtures.rootCa("CN=caPubs root").certificate()));
        stubIssuers(impostor);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void rejects_whenAnIssuersPathLengthDoesNotAllowTheCasBelowIt() throws Exception {
        // given — the middle CA may have no CA below it, yet it certified the lower one
        PkiFixtures.Ca middle = PkiFixtures.lastCa(ROOT_CA, "CN=caPubs middle");
        PkiFixtures.Ca lower = PkiFixtures.intermediateCa(middle, "CN=caPubs lower");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificate(lower));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail lowerDto = buildCertificateDto(CertificateValidationStatus.VALID);
        lowerDto.setCertificateContent(encode(lower.certificate()));
        CertificateDetail middleDto = buildCertificateDto(CertificateValidationStatus.VALID);
        middleDto.setCertificateContent(encode(middle.certificate()));
        stubIssuers(lowerDto, middleDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("path length");
    }

    @Test
    void rejects_whenAnIssuerIsNoLongerValid() throws Exception {
        // given — its stored status was set before its validity ended
        PkiFixtures.Ca expired = PkiFixtures.expiredIntermediateCa(ROOT_CA, "CN=caPubs expired");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificate(expired));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail expiredDto = buildCertificateDto(CertificateValidationStatus.VALID);
        expiredDto.setCertificateContent(encode(expired.certificate()));
        stubIssuers(expiredDto);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("not valid now");
    }

    @Test
    void rejects_whenAHybridIssuerHasAnotherAlternativeKey() throws Exception {
        // given — the issuer's certificate has the name and key that signed the leaf, but not the alternative key
        PkiFixtures.HybridCa hybridCa = PkiFixtures.hybridRootCa("caPubs hybrid");
        PkiFixtures.HybridCa renewed = PkiFixtures.withAnotherAlternativeKey(hybridCa);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.hybridClientCertificate(hybridCa));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail renewedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        renewedDto.setCertificateContent(encode(renewed.ca().certificate()));
        stubIssuers(renewedDto);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void sendsTheHybridIssuer_whenItSignedWithBothKeys() throws Exception {
        // given
        PkiFixtures.HybridCa hybridCa = PkiFixtures.hybridRootCa("caPubs hybrid signer");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.hybridClientCertificate(hybridCa));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail issuerDto = buildCertificateDto(CertificateValidationStatus.VALID);
        issuerDto.setCertificateContent(encode(hybridCa.ca().certificate()));
        stubIssuers(issuerDto);

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(1);
    }

    @Test
    void rejects_whenAnIssuerIsRevoked() throws Exception {
        // given — the revocation is stored, the revalidation that updates the status has not run yet
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail revoked = buildCertificateDto(CertificateValidationStatus.VALID);
        revoked.setState(CertificateState.REVOKED);
        stubIssuers(revoked);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("revoked");
    }

    @Test
    void rejects_whenTheLeafNamesAnotherSerialNumberOfItsIssuer() throws Exception {
        // given — the issuer's other certificate has its name and key, but not the serial number the leaf names
        PkiFixtures.Ca root = PkiFixtures.rootCa("CN=caPubs serial root");
        PkiFixtures.Ca ca = PkiFixtures.intermediateCa(root, "CN=caPubs serial CA");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateNamingIssuerSerial(ca));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail otherCertificate = buildCertificateDto(CertificateValidationStatus.VALID);
        otherCertificate.setCertificateContent(encode(PkiFixtures.longerLivedCertificateOf(ca, root)));
        stubIssuers(otherCertificate);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void rejects_whenAnIntermediateIsMarkedAsNotTrusted() throws Exception {
        // given — the intermediate is still VALID: the revalidation that updates the status has not run yet
        PkiFixtures.Ca intermediate = PkiFixtures.intermediateCa(ROOT_CA, "caPubs distrusted CA");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(intermediate, "CN=device"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        X509CertificateDetail distrusted = (X509CertificateDetail) buildCertificateDto(
                CertificateValidationStatus.VALID);
        distrusted.setCertificateContent(encode(intermediate.certificate()));
        distrusted.setTrustedCa(false);
        stubIssuers(distrusted, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("marked as not trusted");
    }

    @Test
    void rejects_whenTheRootIsNoLongerMarkedAsTrusted() throws Exception {
        // given — the trust was removed, the revalidation that updates the status has not run yet
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        X509CertificateDetail untrustedRoot = (X509CertificateDetail) buildCertificateDto(
                CertificateValidationStatus.VALID);
        untrustedRoot.setTrustedCa(false);
        stubIssuers(untrustedRoot);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("not marked as trusted");
    }

    @Test
    void rejects_whenTheLeafNamesAnotherIssuerOfItsIssuer() throws Exception {
        // given — the leaf names the serial number of its issuer's certificate, as issued by another root
        PkiFixtures.Ca root = PkiFixtures.rootCa("CN=caPubs named root");
        PkiFixtures.Ca ca = PkiFixtures.intermediateCa(root, "CN=caPubs named CA");
        var otherRoot = new X500Name("CN=caPubs other root");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateNamingIssuer(ca, otherRoot));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.VALID);
        issuer.setCertificateContent(encode(ca.certificate()));
        stubIssuers(issuer);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void rejects_whenTheLeafNamesAnotherKeyIdentifierOfItsIssuer() throws Exception {
        // given — the issuer's name and key signed the leaf, but its key identifier is not the one the leaf names
        PkiFixtures.Ca root = PkiFixtures.rootCaWithKeyIdentifier("CN=caPubs key identifier root");
        byte[] anotherKeyIdentifier = {1, 2, 3, 4};
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateNamingKeyIdentifier(root, anotherKeyIdentifier));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.VALID);
        issuer.setCertificateContent(encode(root.certificate()));
        stubIssuers(issuer);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void sendsTheIssuer_whenTheLeafNamesItsKeyIdentifier() throws Exception {
        // given
        PkiFixtures.Ca root = PkiFixtures.rootCaWithKeyIdentifier("CN=caPubs own key identifier root");
        byte[] rootKeyIdentifier = SubjectKeyIdentifier
                .getInstance(ASN1OctetString
                        .getInstance(root.certificate().getExtensionValue(Extension.subjectKeyIdentifier.getId()))
                        .getOctets())
                .getKeyIdentifier();
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateNamingKeyIdentifier(root, rootKeyIdentifier));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.VALID);
        issuer.setCertificateContent(encode(root.certificate()));
        stubIssuers(issuer);

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(1);
    }

    @Test
    void rejects_whenTheIssuersCannotBeSearchedCompletely() throws Exception {
        // given
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID);
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        when(certificateService.getIssuerChainFromInventory(any(SecuredUUID.class)))
                .thenThrow(new InventoryIssuerPathFinder.SearchLimitException("too many candidates"));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("could not be searched completely");
    }

    @Test
    void rejects_whenAnIssuersNameConstraintsDoNotAllowTheCertificatesName() throws Exception {
        // given
        PkiFixtures.Ca constrained = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs constrained",
                        new GeneralName(GeneralName.dNSName, "example.com"));
        GeneralName outsideTheDomain = new GeneralName(GeneralName.dNSName, "device.example.org");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "CN=device", outsideTheDomain));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("name constraints");
    }

    @Test
    void sendsEveryIssuer_whenTheCertificatesNamesAreWithinTheNameConstraints() throws Exception {
        // given
        PkiFixtures.Ca constrained = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs permitting",
                        new GeneralName(GeneralName.dNSName, "example.com"));
        GeneralName insideTheDomain = new GeneralName(GeneralName.dNSName, "device.example.com");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "CN=device", insideTheDomain));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(2);
    }

    @Test
    void rejects_whenAnIssuersEmailConstraintsDoNotAllowTheSubjectsEmailAddress() throws Exception {
        // given — the certificate carries its email address in its subject, not as a subject alternative name
        GeneralName onlyExampleCom = new GeneralName(GeneralName.rfc822Name, "example.com");
        PkiFixtures.Ca constrained = PkiFixtures.intermediateCaPermitting(ROOT_CA, "caPubs email", onlyExampleCom);
        String subjectWithAnotherDomain = "CN=device,E=device@example.org";
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, subjectWithAnotherDomain));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("name constraints");
    }

    @Test
    void sendsEveryIssuer_whenTheEmailAddressSharesItsRdnWithAnotherAttribute() throws Exception {
        // given — the email address is not the first attribute of its multi-valued RDN
        GeneralName onlyExampleCom = new GeneralName(GeneralName.rfc822Name, "example.com");
        PkiFixtures.Ca constrained = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs multi-valued", onlyExampleCom);
        String emailAfterTheCommonName = "CN=device+E=device@example.com";
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, emailAfterTheCommonName));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(2);
    }

    @Test
    void sendsEveryIssuer_whenAnExactPermittedMailboxIsTheSubjectsEmailAddress() throws Exception {
        // given — a '+' in the address must be compared as it is, not escaped
        String mailbox = "ops+device@example.com";
        GeneralName onlyThatMailbox = new GeneralName(GeneralName.rfc822Name, mailbox);
        PkiFixtures.Ca constrained = PkiFixtures.intermediateCaPermitting(ROOT_CA, "caPubs mailbox", onlyThatMailbox);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "CN=device,E=ops\\+device@example.com"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(2);
    }

    @Test
    void rejects_whenAnExactExcludedMailboxIsTheSubjectsEmailAddress() throws Exception {
        // given — a '+' in the address must be compared as it is, not escaped
        String mailbox = "ops+device@example.com";
        GeneralName excludedMailbox = new GeneralName(GeneralName.rfc822Name, mailbox);
        PkiFixtures.Ca constrained = PkiFixtures.intermediateCaExcluding(ROOT_CA, "caPubs excluded", excludedMailbox);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "CN=device,E=ops\\+device@example.com"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("name constraints");
    }

    @Test
    void rejects_whenTheLeafNamesItsIssuersIssuerOnlyByUri() throws Exception {
        // given
        PkiFixtures.Ca root = PkiFixtures.rootCa("CN=caPubs uri root");
        PkiFixtures.Ca ca = PkiFixtures.intermediateCa(root, "CN=caPubs uri CA");
        var issuersIssuerAsUri = new GeneralName(GeneralName.uniformResourceIdentifier, "https://ca.example.com");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateNamingIssuer(ca, issuersIssuerAsUri));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.VALID);
        issuer.setCertificateContent(encode(ca.certificate()));
        stubIssuers(issuer);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void rejects_whenAnIssuersDirectoryNameConstraintsDoNotAllowTheSubject() throws Exception {
        // given
        var onlyExampleOrganization = new GeneralName(new X500Name("O=example"));
        PkiFixtures.Ca constrained = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs directory", onlyExampleOrganization);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "O=other,CN=device"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("name constraints");
    }

    @Test
    void sendsEveryIssuer_whenTheSubjectIsWithinTheIssuersDirectoryNameConstraints() throws Exception {
        // given
        var onlyExampleOrganization = new GeneralName(new X500Name("O=example"));
        PkiFixtures.Ca constrained = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs directory", onlyExampleOrganization);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "O=example,CN=device"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(2);
    }

    @Test
    void rejects_whenAnAncestorsDirectoryNameConstraintsDoNotAllowAnIntermediate() throws Exception {
        // given — the ancestor permits the leaf's name but not the name of the CA between them
        var onlyExampleOrganization = new GeneralName(new X500Name("O=example"));
        PkiFixtures.Ca ancestor = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs ancestor", onlyExampleOrganization);
        PkiFixtures.Ca outsideIntermediate = PkiFixtures.intermediateCa(ancestor, "caPubs outside");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(outsideIntermediate, "O=example,CN=device"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail intermediateDto = buildCertificateDto(CertificateValidationStatus.VALID);
        intermediateDto.setCertificateContent(encode(outsideIntermediate.certificate()));
        CertificateDetail ancestorDto = buildCertificateDto(CertificateValidationStatus.VALID);
        ancestorDto.setCertificateContent(encode(ancestor.certificate()));
        stubIssuers(intermediateDto, ancestorDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("name constraints");
    }

    @Test
    void sendsEveryIssuer_whenASelfIssuedRolloverCaIsNamedOutsideItsAncestorsConstraints() throws Exception {
        // given — RFC 5280 checks no name of a self-issued CA certificate, only the names below it
        var onlyExampleOrganization = new GeneralName(new X500Name("O=example"));
        PkiFixtures.Ca constrained = PkiFixtures
                .intermediateCaPermitting(ROOT_CA, "caPubs rolled over", onlyExampleOrganization);
        PkiFixtures.Ca rolledOver = PkiFixtures.selfIssuedRolloverOf(constrained);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(rolledOver, "O=example,CN=device"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail rolledOverDto = buildCertificateDto(CertificateValidationStatus.VALID);
        rolledOverDto.setCertificateContent(encode(rolledOver.certificate()));
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(rolledOverDto, constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        List<CMPCertificate> caPubs = caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThat(caPubs).hasSize(3);
    }

    @Test
    void rejects_whenAnIssuersNameConstraintsSetSubtreeBounds() throws Exception {
        // given
        GeneralName exampleCom = new GeneralName(GeneralName.dNSName, "example.com");
        PkiFixtures.Ca bounded = PkiFixtures.intermediateCaWithBoundedSubtree(ROOT_CA, "caPubs bounded", exampleCom);
        GeneralName insideTheDomain = new GeneralName(GeneralName.dNSName, "device.example.com");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(bounded, "CN=device", insideTheDomain));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail boundedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        boundedDto.setCertificateContent(encode(bounded.certificate()));
        stubIssuers(boundedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("subtree bounds");
    }

    @Test
    void rejects_whenTheLeafNamesItsIssuersIssuerWithTheRdnsInAnotherOrder() throws Exception {
        // given — the leaf names its issuer's issuer with the same RDNs in reverse order, which is another name
        PkiFixtures.Ca root = PkiFixtures.rootCa("caPubs ordered root,O=example");
        PkiFixtures.Ca ca = PkiFixtures.intermediateCa(root, "caPubs ordered CA");
        var reversedRootName = new X500Name("O=example,CN=caPubs ordered root");
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateNamingIssuer(ca, reversedRootName));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail issuer = buildCertificateDto(CertificateValidationStatus.VALID);
        issuer.setCertificateContent(encode(ca.certificate()));
        stubIssuers(issuer);

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build).isInstanceOf(CmpCrmfValidationException.class).hasMessageContaining("did not sign");
    }

    @Test
    void rejects_whenAnIssuersNameConstraintsUseANameFormThatCannotBeChecked() throws Exception {
        // given
        GeneralName registeredId = new GeneralName(GeneralName.registeredID, "1.2.3.4");
        PkiFixtures.Ca constrained = PkiFixtures.intermediateCaPermitting(ROOT_CA, "caPubs registered", registeredId);
        Certificate leaf = buildLeafCertificate(CertificateValidationStatus.VALID,
                PkiFixtures.clientCertificateFor(constrained, "CN=device"));
        when(validationStatusPoller.resolveOrKeep(leaf.getUuid(), CertificateValidationStatus.VALID))
                .thenReturn(CertificateValidationStatus.VALID);
        CertificateDetail constrainedDto = buildCertificateDto(CertificateValidationStatus.VALID);
        constrainedDto.setCertificateContent(encode(constrained.certificate()));
        stubIssuers(constrainedDto, buildCertificateDto(CertificateValidationStatus.VALID));

        // when
        ThrowingCallable build = () -> caPubsBuilder.build(TID, PKIBody.TYPE_INIT_REQ, leaf);

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("name constraints");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void stubIssuers(CertificateDetail... issuers) throws NotFoundException {
        when(certificateService.getIssuerChainFromInventory(any(SecuredUUID.class))).thenReturn(List.of(issuers));
    }

    private static Certificate buildLeafCertificate(CertificateValidationStatus validationStatus) {
        return buildLeafCertificate(validationStatus, LEAF);
    }

    private static Certificate buildLeafCertificate(CertificateValidationStatus validationStatus,
            X509Certificate content) {
        return aCertificate()
                .withUuid(UUID.randomUUID())
                .withSerialNumber("01")
                .withValidationStatus(validationStatus)
                .withCertificateContent(aCertificateContent().withContent(encode(content)).build())
                .build();
    }

    private static CertificateDetail buildCertificateDto(CertificateValidationStatus status) {
        X509CertificateDetail dto = new X509CertificateDetail();
        dto.setTrustedCa(true);
        dto.setUuid(UUID.randomUUID().toString());
        dto.setFingerprint("aa:bb:cc");
        dto.setValidationStatus(status);
        dto.setCertificateContent(CA_CERT_BASE64);
        return dto;
    }

    private static String encode(X509Certificate certificate) {
        try {
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException("test setup failed: cannot encode the fixture certificate", e);
        }
    }
}
