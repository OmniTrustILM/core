package com.otilm.core.integration.search;

import com.otilm.api.model.client.certificate.CertificateSearchRequestDto;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyFilter;
import static org.assertj.core.api.Assertions.assertThat;

/** The filters of the inventory on the type of a certificate and on the fields only a CVC has. */
@Transactional
class CertificateCvcFilterITest extends BaseSpringBootTest {

    @Autowired
    private CertificateServiceImpl certificateService;

    @Autowired
    private CertificateUploadService uploadService;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CvcCertificateTypeHandler handler;

    private Certificate x509;
    private CvcCertificateEntity cvca;
    private CvcCertificateEntity dv;
    private CvcCertificateEntity terminal;

    @BeforeEach
    void storeCertificatesOfBothTypes() throws Exception {
        x509 = certificateRepository.save(aCertificate().withCommonName("x509").build());
        cvca = uploadSample("cvca.cvc-der");
        dv = uploadSample("dv.cvc-der");
        terminal = uploadSample("terminal-00001.cvc-der");
    }

    @Test
    void selectsTheCvcs_whenFilteringByTheTypeCvc() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup

        // when
        Set<String> found = search(FilterField.CERTIFICATE_TYPE, "CVC");

        // then
        assertThat(found).containsExactlyInAnyOrder(readUuid(cvca), readUuid(dv), readUuid(terminal));
    }

    @Test
    void selectsTheX509Certificate_whenFilteringByTheTypeX509() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup

        // when
        Set<String> found = search(FilterField.CERTIFICATE_TYPE, "X.509");

        // then
        assertThat(found).containsExactly(readUuid(x509));
    }

    @Test
    void selectsTheCertificateWithTheHolderReference_whenFilteringByIt() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup

        // when
        Set<String> found = search(FilterField.HOLDER_REFERENCE, dv.getHolderReference());

        // then
        assertThat(found).containsExactly(readUuid(dv));
    }

    @Test
    void selectsTheCertificatesOfTheAuthority_whenFilteringByTheAuthorityReference() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup

        // when
        Set<String> found = search(FilterField.AUTHORITY_REFERENCE, terminal.getAuthorityReference());

        // then
        assertThat(found).containsExactly(readUuid(terminal));
    }

    @Test
    void selectsTheCertificatesOfTheRole_whenFilteringByTheRole() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup

        // when
        Set<String> found = search(FilterField.CVC_ROLE, "dv-domestic");

        // then
        assertThat(found).containsExactly(readUuid(dv));
    }

    @Test
    void selectsTheCertificatesOfTheTerminalType_whenFilteringByIt() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup

        // when
        Set<String> found = search(FilterField.CVC_TERMINAL_TYPE, terminal.getTerminalType());

        // then
        assertThat(found).contains(readUuid(terminal)).doesNotContain(readUuid(x509));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Set<String> search(FilterField field, String value) {
        CertificateSearchRequestDto request = new CertificateSearchRequestDto();
        request.setPageNumber(1);
        request.setItemsPerPage(50);
        request
                .setFilters(List
                        .of(aPropertyFilter(field, FilterConditionOperator.EQUALS, new ArrayList<>(List.of(value)))));
        return certificateService
                .listCertificates(SecurityFilter.create(), request)
                .getCertificates()
                .stream()
                .map(CertificateDto::getUuid)
                .collect(Collectors.toSet());
    }

    private CvcCertificateEntity uploadSample(String sample) throws Exception {
        uploadService.upload(Base64.getEncoder().encodeToString(read(sample)), List.of(), true);
        String fingerprint = handler.parseCertificate(read(sample)).orElseThrow().properties().fingerprint();
        return CvcCertificateEntity.from(certificateRepository.findByFingerprint(fingerprint).orElseThrow());
    }

    private static String readUuid(Certificate certificate) {
        return certificate.getUuid().toString();
    }
}
