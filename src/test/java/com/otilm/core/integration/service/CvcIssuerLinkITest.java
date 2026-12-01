package com.otilm.core.integration.service;

import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateChainService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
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

    @Test
    void linksTheTerminalToItsDvAndTheDvToItsCvca_whenTheChainIsInTheInventory() throws Exception {
        // given
        Certificate cvca = uploadSample("cvca.cvc-der");
        Certificate dv = uploadSample("dv.cvc-der");
        Certificate terminal = uploadSample("terminal-00001.cvc-der");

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
    }

    @Test
    void reportsTheChainIncomplete_whenTheIssuerIsNotInTheInventory() throws Exception {
        // given
        Certificate terminal = uploadSample("terminal-00001.cvc-der");

        // when
        boolean complete = chainService.completeCertificateChain(terminal, new ArrayList<>(List.of(terminal)));

        // then
        assertThat(complete).isFalse();
        assertThat(certificateRepository.findByUuid(terminal.getUuid()).orElseThrow().getIssuerCertificateUuid())
                .isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Certificate uploadSample(String sample) throws Exception {
        uploadService.upload(Base64.getEncoder().encodeToString(read(sample)), List.of(), true);
        String fingerprint = handler.parseCertificate(read(sample)).orElseThrow().properties().fingerprint();
        return certificateRepository.findByFingerprint(fingerprint).orElseThrow();
    }
}
