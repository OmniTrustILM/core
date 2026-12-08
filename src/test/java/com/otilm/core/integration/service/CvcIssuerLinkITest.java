package com.otilm.core.integration.service;

import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateChainService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.util.BaseSpringBootTest;
import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.hibernate.Hibernate;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;

@Transactional
class CvcIssuerLinkITest extends BaseSpringBootTest {

    @Autowired
    private CertificateUploadService uploadService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateChainService chainService;
    @Autowired
    private CvcCertificateTypeHandler handler;
    @Autowired
    private EntityManager entityManager;

    @Test
    void linksTheTerminalToItsDvAndTheDvToItsCvca_whenTheChainIsInTheInventory() throws Exception {
        // given
        Certificate cvca = uploadSample("cvca.cvc-der");
        Certificate dv = uploadSample("dv.cvc-der");
        Certificate terminal = uploadSample("terminal-00001.cvc-der");
        String algorithmOfTheDvKey = "SHA256withECDSA";
        detachFromThePersistenceContext();

        // when
        List<Certificate> chain = new ArrayList<>(List.of(terminal));
        boolean complete = chainService.completeCertificateChain(terminal, chain);

        // then
        assertThat(complete).isTrue();
        assertThat(chain)
                .extracting(Certificate::getUuid)
                .containsExactly(terminal.getUuid(), dv.getUuid(), cvca.getUuid());
        assertThat(certificateRepository.findByUuid(terminal.getUuid()).orElseThrow().getIssuerCertificateUuid())
                .isEqualTo(dv.getUuid());
        assertThat(certificateRepository.findByUuid(dv.getUuid()).orElseThrow().getIssuerCertificateUuid())
                .isEqualTo(cvca.getUuid());
        assertThat(certificateRepository.findByUuid(cvca.getUuid()).orElseThrow().getIssuerCertificateUuid()).isNull();
        assertThat(certificateRepository.findByUuid(terminal.getUuid()).orElseThrow().getSignatureAlgorithm())
                .isEqualTo(algorithmOfTheDvKey);
    }

    @Test
    void reportsTheChainIncomplete_whenTheIssuerIsNotInTheInventory() throws Exception {
        // given
        Certificate terminal = uploadSample("terminal-00001.cvc-der");
        detachFromThePersistenceContext();

        // when
        boolean complete = chainService.completeCertificateChain(terminal, new ArrayList<>(List.of(terminal)));

        // then
        assertThat(complete).isFalse();
        assertThat(certificateRepository.findByUuid(terminal.getUuid()).orElseThrow().getIssuerCertificateUuid())
                .isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** The certificate as validation gets it: with its content loaded, since nothing loads it once detached. */
    private Certificate uploadSample(String sample) throws Exception {
        uploadService.upload(Base64.getEncoder().encodeToString(read(sample)), List.of(), true);
        String fingerprint = handler.parseCertificate(read(sample)).orElseThrow().properties().fingerprint();
        Certificate certificate = certificateRepository.findByFingerprint(fingerprint).orElseThrow();
        Hibernate.initialize(certificate.getCertificateContent());
        return certificate;
    }

    /** Leaves the link to be stored by the update of the service alone, not by a flush of the changed entities. */
    private void detachFromThePersistenceContext() {
        entityManager.flush();
        entityManager.clear();
    }
}
