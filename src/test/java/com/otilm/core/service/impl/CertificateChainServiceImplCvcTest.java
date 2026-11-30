package com.otilm.core.service.impl;

import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.CertificateChainWriter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.certificate.type.cvc.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** How the chain of a certificate of a type other than X.509 is linked, through the handler of the type. */
@ExtendWith(MockitoExtension.class)
class CertificateChainServiceImplCvcTest {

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
        when(registry.find(CertificateType.CVC.getCode())).thenReturn(Optional.of(handler));
        service = new CertificateChainServiceImpl(certificateRepository, x509CertificateRepository, chainWriter,
                certificateService, registry);
    }

    @Test
    void linksTheTerminalToItsDv_whenTheDvIsInTheInventory() throws Exception {
        // given
        CvcCertificateEntity terminal = stored("terminal-00001.cvc-der");
        CvcCertificateEntity dv = stored("dv.cvc-der");
        issuersOf("SEILMDV00001", dv);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), dv.getUuid());
        assertThat(terminal.getIssuerCertificateUuid()).isEqualTo(dv.getUuid());
    }

    @Test
    void linksTheDvToItsCvcaAsWell_whenTheDvHasNoIssuerYet() throws Exception {
        // given
        CvcCertificateEntity terminal = stored("terminal-00001.cvc-der");
        CvcCertificateEntity dv = stored("dv.cvc-der");
        CvcCertificateEntity cvca = stored("cvca.cvc-der");
        issuersOf("SEILMDV00001", dv);
        issuersOf("SEILMCVCA00001", cvca);

        // when
        service.updateCertificateChain(terminal);

        // then
        verify(chainWriter).applyIssuerReference(terminal.getUuid(), dv.getUuid());
        verify(chainWriter).applyIssuerReference(dv.getUuid(), cvca.getUuid());
    }

    @Test
    void takesTheCertificateWhoseKeyVerifies_whenSeveralCarryTheReferenceOfTheIssuer() throws Exception {
        // given
        CvcCertificateEntity dv = stored("dv.cvc-der");
        CvcCertificateEntity linkOfAnotherKey = stored("link-same-reference.cvc-der");
        CvcCertificateEntity cvca = stored("cvca.cvc-der");
        issuersOf("SEILMCVCA00001", linkOfAnotherKey, cvca);

        // when
        service.updateCertificateChain(dv);

        // then
        verify(chainWriter).applyIssuerReference(dv.getUuid(), cvca.getUuid());
    }

    @Test
    void linksNothing_whenTheCertificateIsASelfSignedCvca() throws Exception {
        // given
        CvcCertificateEntity cvca = stored("cvca.cvc-der");

        // when
        service.updateCertificateChain(cvca);

        // then
        verifyNoInteractions(chainWriter);
    }

    @Test
    void linksNothing_whenNoCandidateHasTheKeyThatSigned() throws Exception {
        // given
        CvcCertificateEntity dv = stored("dv.cvc-der");
        CvcCertificateEntity unrelated = stored("link-same-reference.cvc-der");
        issuersOf("SEILMCVCA00001", unrelated);

        // when
        service.updateCertificateChain(dv);

        // then
        verify(chainWriter, never()).applyIssuerReference(dv.getUuid(), unrelated.getUuid());
        assertThat(dv.getIssuerCertificateUuid()).isNull();
    }

    @Test
    void reportsTheChainComplete_whenItEndsInASelfSignedCvca() {
        // given
        CvcCertificateEntity cvca = stored("cvca.cvc-der");

        // when
        boolean complete = service.completeCertificateChain(cvca, new ArrayList<>(List.of(cvca)));

        // then
        assertThat(complete).isTrue();
    }

    @Test
    void reportsTheChainIncomplete_whenTheIssuerIsNotInTheInventory() {
        // given
        CvcCertificateEntity terminal = stored("terminal-00001.cvc-der");
        issuersOf("SEILMDV00001");

        // when
        boolean complete = service.completeCertificateChain(terminal, new ArrayList<>(List.of(terminal)));

        // then
        assertThat(complete).isFalse();
    }

    private void issuersOf(String holderReference, Certificate... certificates) {
        List<CvcCertificateEntity> entities = new ArrayList<>();
        for (Certificate certificate : certificates) {
            entities.add(CvcCertificateEntity.from(certificate));
        }
        when(cvcCertificateRepository.findByHolderReference(holderReference)).thenReturn(entities);
    }

    private CvcCertificateEntity stored(String sample) {
        CvcCertificateEntity entity = (CvcCertificateEntity) handler
                .stampIssued(new CvcCertificateEntity(), handler.parseCertificate(read(sample)).orElseThrow());
        entity.setUuid(UUID.randomUUID());
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(read(sample)));
        entity.setCertificateContent(content);
        return entity;
    }
}
