package com.otilm.core.service.impl;

import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.CertificateChainWriter;
import com.otilm.core.util.CvcMutatedFixtures;
import com.otilm.core.util.CvcMutatedFixtures.SignedPair;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** How the chain of a certificate of a type other than X.509 is linked, through the handler of the type. */
@ExtendWith(MockitoExtension.class)
class CertificateChainServiceImplCvcTest {

    private static final int AUTHORITY_REFERENCE_TAG = 0x42;

    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private X509CertificateRepository x509CertificateRepository;
    @Mock
    private CertificateChainWriter chainWriter;
    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private CertificateTypeHandlerRegistry registry;
    @Mock
    private CvcCertificateRepository cvcCertificateRepository;

    private CertificateChainServiceImpl service;
    private CvcCertificateTypeHandler handler;

    @BeforeEach
    void createTheService() {
        handler = new CvcCertificateTypeHandler();
        handler.setCvcCertificateRepository(cvcCertificateRepository);
        lenient().when(registry.find(CertificateType.CVC.getCode())).thenReturn(Optional.of(handler));
        service = new CertificateChainServiceImpl(certificateRepository, x509CertificateRepository, chainWriter,
                certificateService, registry);
    }

    @Test
    void linksTheTerminalToItsDv_whenTheDvIsInTheInventory() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der");
        stubTheIssuersOf("SEILMDV00001", dv);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), dv.getUuid());
        assertThat(terminal.getIssuerCertificateUuid()).isEqualTo(dv.getUuid());
    }

    @Test
    void setsTheSignatureAlgorithmOfTheIssuer_whenTheTerminalIsLinked() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-p384-00005.cvc-der");
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der");
        stubTheIssuersOf("SEILMDV00001", dv);
        String algorithmOfTheDvKey = CvcCrypto
                .signatureAlgorithmOf(CvcCodec.parseCertificate(read("dv.cvc-der")).body().publicKey());

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applySignatureAlgorithm(terminal.getUuid(), algorithmOfTheDvKey);
        assertThat(terminal.getSignatureAlgorithm()).isEqualTo(algorithmOfTheDvKey);
    }

    @Test
    void writesTheSignatureAlgorithmBeforeTheLink_whenTheTerminalIsLinked() throws Exception {
        // given — the link is the last write, so that a failure of the first is retried at the next validation
        CvcCertificateEntity terminal = createStoredCvc("terminal-p384-00005.cvc-der");
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der");
        stubTheIssuersOf("SEILMDV00001", dv);

        // when
        service.updateCertificateChain(terminal);

        // then
        InOrder writes = inOrder(chainWriter);
        writes.verify(chainWriter).applySignatureAlgorithm(eq(terminal.getUuid()), anyString());
        writes.verify(chainWriter).applyIssuerReference(terminal.getUuid(), dv.getUuid());
    }

    @Test
    void setsTheSignatureAlgorithmOfTheIssuerKeyAndNotOfItsOwn_whenTheTerminalKeyUsesAnotherHash() throws Exception {
        // given
        SignedPair signed = CvcMutatedFixtures.terminalSignedWithSha384DocumentVerifierKey();
        String hashOfTheIssuerKey = "SHA384withECDSA";
        CvcCertificateEntity terminal = createStoredCvc(signed.certificate());
        CvcCertificateEntity verifier = createStoredCvc(signed.issuer());
        stubTheIssuersOf(verifier.getHolderReference(), verifier);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applySignatureAlgorithm(terminal.getUuid(), hashOfTheIssuerKey);
        assertThat(terminal.getSignatureAlgorithm()).isEqualTo(hashOfTheIssuerKey);
    }

    @Test
    void linksTheDvToItsCvcaAsWell_whenTheDvHasNoIssuerYet() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der");
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der");
        stubTheIssuersOf("SEILMDV00001", dv);
        stubTheIssuersOf("SEILMCVCA00001", cvca);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), dv.getUuid());
        verify(chainWriter).applyIssuerReference(dv.getUuid(), cvca.getUuid());
    }

    @Test
    void takesTheCertificateWhoseKeyVerifies_whenSeveralCarryTheReferenceOfTheIssuer() throws Exception {
        // given
        CvcCertificateEntity link = createStoredCvc("rollover-link.cvc-der");
        CvcCertificateEntity cvcaOfAnotherKey = createStoredCvc("link-same-reference.cvc-der");
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der");
        stubTheIssuersOf("SEILMRCVCA00001", cvcaOfAnotherKey, oldCvca);

        // when
        service.updateCertificateChain(link);

        // then
        verify(chainWriter).applyIssuerReference(link.getUuid(), oldCvca.getUuid());
        verify(chainWriter, never()).applyIssuerReference(link.getUuid(), cvcaOfAnotherKey.getUuid());
    }

    @Test
    void linksNothing_whenTheCertificateIsASelfSignedCvca() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der");

        // when
        service.updateCertificateChain(cvca);

        // then
        verifyNoInteractions(chainWriter);
    }

    @Test
    void linksNothing_whenNoCandidateHasTheKeyThatSigned() throws Exception {
        // given
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der");
        byte[] anotherKey = CvcMutatedFixtures.keyOf("rollover-old-cvca.cvc-der");
        CvcCertificateEntity cvcaOfAnotherKey = createStoredCvc(
                CvcMutatedFixtures.certificateWithKey("cvca.cvc-der", anotherKey));
        stubTheIssuersOf("SEILMCVCA00001", cvcaOfAnotherKey);

        // when
        service.updateCertificateChain(dv);

        // then
        verify(chainWriter, never()).applyIssuerReference(dv.getUuid(), cvcaOfAnotherKey.getUuid());
        assertThat(dv.getIssuerCertificateUuid()).isNull();
    }

    @Test
    void linksTheDvThatExpiresLast_whenARenewalKeptTheKeyAndTheReference() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");
        CvcCertificateEntity oldDv = createStoredCvc("dv.cvc-der");
        CvcCertificateEntity renewedDv = createStoredCvc("dv.cvc-der");
        renewedDv.setNotAfter(Date.from(oldDv.getNotAfter().toInstant().plus(90, ChronoUnit.DAYS)));
        stubTheIssuersOf("SEILMDV00001", oldDv, renewedDv);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), renewedDv.getUuid());
        verify(chainWriter, never()).applyIssuerReference(terminal.getUuid(), oldDv.getUuid());
    }

    @Test
    void linksTheDvThatIsEffective_whenARenewalThatExpiresLaterIsNotEffectiveYet() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");
        CvcCertificateEntity currentDv = createStoredCvc("dv.cvc-der");
        currentDv.setNotBefore(Date.from(Instant.now().minus(30, ChronoUnit.DAYS)));
        CvcCertificateEntity futureDv = createStoredCvc("dv.cvc-der");
        futureDv.setNotBefore(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)));
        futureDv.setNotAfter(Date.from(currentDv.getNotAfter().toInstant().plus(90, ChronoUnit.DAYS)));
        stubTheIssuersOf("SEILMDV00001", futureDv, currentDv);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), currentDv.getUuid());
        verify(chainWriter, never()).applyIssuerReference(terminal.getUuid(), futureDv.getUuid());
    }

    @Test
    void linksTheSelfSignedCvca_whenALinkCertificateHasItsKeyAndReferenceAndExpiresLater() throws Exception {
        // given
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der");
        CvcCertificateEntity root = createStoredCvc("cvca.cvc-der");
        byte[] referenceOfThePreviousCvca = "SEILMCVCA00000".getBytes(StandardCharsets.ISO_8859_1);
        CvcCertificateEntity link = createStoredCvc(CvcMutatedFixtures
                .certificateWithFieldValue("cvca.cvc-der", AUTHORITY_REFERENCE_TAG, referenceOfThePreviousCvca));
        link.setNotAfter(Date.from(root.getNotAfter().toInstant().plus(90, ChronoUnit.DAYS)));
        stubTheIssuersOf("SEILMCVCA00001", link, root);

        // when
        service.updateCertificateChain(dv);

        // then
        verify(chainWriter).applyIssuerReference(dv.getUuid(), root.getUuid());
        verify(chainWriter, never()).applyIssuerReference(dv.getUuid(), link.getUuid());
    }

    @Test
    void reportsTheChainComplete_whenItEndsInASelfSignedCvca() {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der");

        // when
        boolean complete = service.completeCertificateChain(cvca, new ArrayList<>(List.of(cvca)));

        // then
        assertThat(complete).isTrue();
    }

    @Test
    void reportsTheChainIncomplete_whenTheIssuerIsNotInTheInventory() {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");
        stubTheIssuersOf("SEILMDV00001");

        // when
        boolean complete = service.completeCertificateChain(terminal, new ArrayList<>(List.of(terminal)));

        // then
        assertThat(complete).isFalse();
    }

    @Test
    void returnsTheIncompleteChain_whenTheIssuerOfTheCvcIsDeletedWhileTheChainIsRead() {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der");
        UUID deletedIssuer = UUID.randomUUID();
        terminal.setIssuerCertificateUuid(deletedIssuer);
        when(certificateRepository.findCertificateChainUuids(eq(terminal.getUuid()), anyInt()))
                .thenReturn(List.of(terminal.getUuid().toString(), deletedIssuer.toString()));
        when(certificateRepository.findChainWithAssociationsByUuidIn(List.of(deletedIssuer))).thenReturn(List.of());

        // when
        Certificate last = service.constructCertificateChainFromInventory(terminal, new ArrayList<>());

        // then
        assertThat(last).isSameAs(terminal);
        assertThat(terminal.getIssuerCertificateUuid()).isNull();
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), null);
        verify(chainWriter, never()).clearIssuerReference(any());
    }

    @Test
    void reportsTheChainIncomplete_whenTwoCertificatesAreIssuedByEachOther() {
        // given
        CertificateTypeHandler mutual = mock(CertificateTypeHandler.class);
        lenient().when(registry.find(CertificateType.CVC.getCode())).thenReturn(Optional.of(mutual));
        lenient().when(mutual.isIssuedBy(any(), any())).thenReturn(false);
        CvcCertificateEntity first = createStoredCvc("terminal-00001.cvc-der");
        CvcCertificateEntity second = createStoredCvc("terminal-00002.cvc-der");
        ParsedCertificate parsedFirst = new ParsedCertificate("cvc", new byte[]{1}, null);
        ParsedCertificate parsedSecond = new ParsedCertificate("cvc", new byte[]{2}, null);
        when(mutual.parseCertificate(read("terminal-00001.cvc-der"))).thenReturn(Optional.of(parsedFirst));
        when(mutual.parseCertificate(read("terminal-00002.cvc-der"))).thenReturn(Optional.of(parsedSecond));
        when(mutual.issuerCandidates(first)).thenReturn(List.of(second));
        when(mutual.issuerCandidates(second)).thenReturn(List.of(first));
        when(mutual.isIssuedBy(parsedFirst, parsedSecond)).thenReturn(true);
        when(mutual.isIssuedBy(parsedSecond, parsedFirst)).thenReturn(true);
        when(certificateRepository.findCertificateChainUuids(eq(first.getUuid()), anyInt()))
                .thenReturn(List.of(first.getUuid().toString(), second.getUuid().toString()));
        when(certificateRepository.findChainWithAssociationsByUuidIn(List.of(second.getUuid())))
                .thenReturn(List.of(second));
        lenient()
                .when(certificateRepository.findCertificateChainUuids(eq(second.getUuid()), anyInt()))
                .thenReturn(List.of(second.getUuid().toString(), first.getUuid().toString()));
        lenient()
                .when(certificateRepository.findChainWithAssociationsByUuidIn(List.of(first.getUuid())))
                .thenReturn(List.of(first));

        // when
        List<Certificate> chain = new ArrayList<>(List.of(first));
        boolean complete = service.completeCertificateChain(first, chain);

        // then
        assertThat(complete).isFalse();
        assertThat(chain).containsExactly(first, second);
    }

    @Test
    void reportsTheChainIncomplete_whenACircleDoesNotIncludeTheCertificateTheChainStartsFrom() {
        // given — the first one is issued by the second, which and the third are issued by each other
        CertificateTypeHandler mutual = mock(CertificateTypeHandler.class);
        lenient().when(registry.find(CertificateType.CVC.getCode())).thenReturn(Optional.of(mutual));
        lenient().when(mutual.isIssuedBy(any(), any())).thenReturn(false);
        CvcCertificateEntity first = createStoredCvc("terminal-00001.cvc-der");
        CvcCertificateEntity second = createStoredCvc("terminal-00002.cvc-der");
        CvcCertificateEntity third = createStoredCvc("terminal-p384-00005.cvc-der");
        ParsedCertificate parsedFirst = new ParsedCertificate("cvc", new byte[]{1}, null);
        ParsedCertificate parsedSecond = new ParsedCertificate("cvc", new byte[]{2}, null);
        ParsedCertificate parsedThird = new ParsedCertificate("cvc", new byte[]{3}, null);
        when(mutual.parseCertificate(read("terminal-00001.cvc-der"))).thenReturn(Optional.of(parsedFirst));
        when(mutual.parseCertificate(read("terminal-00002.cvc-der"))).thenReturn(Optional.of(parsedSecond));
        when(mutual.parseCertificate(read("terminal-p384-00005.cvc-der"))).thenReturn(Optional.of(parsedThird));
        when(mutual.issuerCandidates(first)).thenReturn(List.of(second));
        when(mutual.issuerCandidates(second)).thenReturn(List.of(third));
        when(mutual.issuerCandidates(third)).thenReturn(List.of(second));
        when(mutual.isIssuedBy(parsedFirst, parsedSecond)).thenReturn(true);
        when(mutual.isIssuedBy(parsedSecond, parsedThird)).thenReturn(true);
        when(mutual.isIssuedBy(parsedThird, parsedSecond)).thenReturn(true);
        when(certificateRepository.findCertificateChainUuids(eq(first.getUuid()), anyInt()))
                .thenReturn(
                        List.of(first.getUuid().toString(), second.getUuid().toString(), third.getUuid().toString()));
        when(certificateRepository.findChainWithAssociationsByUuidIn(List.of(second.getUuid(), third.getUuid())))
                .thenReturn(List.of(second, third));
        lenient()
                .when(certificateRepository.findCertificateChainUuids(eq(third.getUuid()), anyInt()))
                .thenReturn(List.of(third.getUuid().toString(), second.getUuid().toString()));
        lenient()
                .when(certificateRepository.findChainWithAssociationsByUuidIn(List.of(second.getUuid())))
                .thenReturn(List.of(second));

        // when
        List<Certificate> chain = new ArrayList<>(List.of(first));
        boolean complete = service.completeCertificateChain(first, chain);

        // then
        assertThat(complete).isFalse();
        assertThat(chain).containsExactly(first, second, third);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void stubTheIssuersOf(String holderReference, Certificate... certificates) {
        List<CvcCertificateEntity> entities = new ArrayList<>();
        for (Certificate certificate : certificates) {
            entities.add(CvcCertificateEntity.from(certificate));
        }
        when(cvcCertificateRepository.findByHolderReference(holderReference)).thenReturn(entities);
    }

    private CvcCertificateEntity createStoredCvc(String sample) {
        return createStoredCvc(read(sample));
    }

    private CvcCertificateEntity createStoredCvc(byte[] encoded) {
        CvcCertificateEntity entity = (CvcCertificateEntity) handler
                .stampIssued(new CvcCertificateEntity(), handler.parseCertificate(encoded).orElseThrow());
        entity.setUuid(UUID.randomUUID());
        entity
                .setCertificateContent(
                        aCertificateContent().withContent(Base64.getEncoder().encodeToString(encoded)).build());
        return entity;
    }
}
