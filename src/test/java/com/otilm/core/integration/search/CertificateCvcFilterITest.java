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

    private static final String INSPECTION_SYSTEM = "0.4.0.127.0.7.3.1.2.1";
    private static final String AUTHENTICATION_TERMINAL = "0.4.0.127.0.7.3.1.2.2";
    private static final String SIGNATURE_TERMINAL = "0.4.0.127.0.7.3.1.2.3";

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
        var cvcType = "CVC";

        // when
        Set<String> found = search(FilterField.CERTIFICATE_TYPE, cvcType);

        // then
        assertThat(found).containsExactlyInAnyOrder(readUuid(cvca), readUuid(dv), readUuid(terminal));
    }

    @Test
    void selectsTheX509Certificate_whenFilteringByTheTypeX509() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup
        var x509Type = "X.509";

        // when
        Set<String> found = search(FilterField.CERTIFICATE_TYPE, x509Type);

        // then
        assertThat(found).containsExactly(readUuid(x509));
    }

    @Test
    void selectsTheCertificateWithTheHolderReference_whenFilteringByIt() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup
        var holderReferenceOfTheDv = dv.getHolderReference();

        // when
        Set<String> found = search(FilterField.HOLDER_REFERENCE, holderReferenceOfTheDv);

        // then
        assertThat(found).containsExactly(readUuid(dv));
    }

    @Test
    void selectsTheCertificatesOfTheAuthority_whenFilteringByTheAuthorityReference() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup
        var authorityReferenceOfTheTerminal = terminal.getAuthorityReference();

        // when
        Set<String> found = search(FilterField.AUTHORITY_REFERENCE, authorityReferenceOfTheTerminal);

        // then
        assertThat(found).containsExactly(readUuid(terminal));
    }

    @Test
    void selectsTheCertificatesOfTheRole_whenFilteringByTheRole() {
        // given — an X.509 certificate, a CVCA, a DV and a terminal stored by the setup
        var domesticDvRole = "dv-domestic";

        // when
        Set<String> found = search(FilterField.CVC_ROLE, domesticDvRole);

        // then
        assertThat(found).containsExactly(readUuid(dv));
    }

    @Test
    void selectsTheCertificatesOfTheTerminalType_whenFilteringByIt() {
        // given — the DV is of another terminal type than the CVCA and the terminal
        var requestedTerminalType = terminal.getTerminalType();
        dv.setTerminalType(AUTHENTICATION_TERMINAL);
        certificateRepository.save(dv);

        // when
        Set<String> found = search(FilterField.CVC_TERMINAL_TYPE, requestedTerminalType);

        // then
        assertThat(found).containsExactlyInAnyOrder(readUuid(cvca), readUuid(terminal));
    }

    @Test
    void selectsTheCertificatesOfATerminalTypeWithNoName_whenFilteringByItsStoredIdentifier() {
        // given — the DV states a terminal type the platform has no name for
        var unnamedTerminalType = "0.4.0.127.0.7.3.1.2.9";
        dv.setTerminalType(unnamedTerminalType);
        certificateRepository.save(dv);

        // when
        Set<String> found = search(FilterField.CVC_TERMINAL_TYPE, unnamedTerminalType);

        // then
        assertThat(found).containsExactly(readUuid(dv));
    }

    @Test
    void selectsTheCertificatesGrantingTheRight_whenFilteringByTheNameOfARightOfAnInspectionSystem() {
        // given — the DV is an inspection system with both rights, the CVCA a signature terminal setting the same bit
        // as the iris right, and the terminal an authentication terminal
        var irisRight = "Read DG4 (iris)";
        var sameBitAsTheIrisRight = "02";
        var fingerprintAndIrisRights = "03";
        var privilegedTerminalOnly = "0000000008";
        grant(cvca, SIGNATURE_TERMINAL, sameBitAsTheIrisRight);
        grant(dv, INSPECTION_SYSTEM, fingerprintAndIrisRights);
        grant(terminal, AUTHENTICATION_TERMINAL, privilegedTerminalOnly);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, irisRight);

        // then
        assertThat(found).containsExactly(readUuid(dv));
    }

    @Test
    void selectsTheCertificatesGrantingTheRight_whenFilteringByTheNameOfARightOfAnAuthenticationTerminal() {
        // given — bit 3 of the five bytes is the privileged terminal
        var privilegedTerminalRight = "Privileged terminal";
        var fingerprintRightOnly = "01";
        var fingerprintAndIrisRights = "03";
        var privilegedTerminalOnly = "0000000008";
        grant(cvca, INSPECTION_SYSTEM, fingerprintRightOnly);
        grant(dv, INSPECTION_SYSTEM, fingerprintAndIrisRights);
        grant(terminal, AUTHENTICATION_TERMINAL, privilegedTerminalOnly);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, privilegedTerminalRight);

        // then
        assertThat(found).containsExactly(readUuid(terminal));
    }

    @Test
    void selectsTheCertificatesGrantingTheRight_whenTheRightIsInTheFirstOfTheFiveBytes() {
        // given — bit 32 of the five bytes is the write right of data group 22, held in the first byte
        var writeDataGroup22 = "Write DG22";
        var onlyWriteDataGroup22 = "0100000000";
        grant(terminal, AUTHENTICATION_TERMINAL, onlyWriteDataGroup22);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, writeDataGroup22);

        // then
        assertThat(found).containsExactly(readUuid(terminal));
    }

    @Test
    void selectsNoCertificate_whenTheAccessRightsAreNotTheWidthOfTheTerminalType() {
        // given — one byte for an authentication terminal, whose rights are five bytes
        var writeDataGroup22 = "Write DG22";
        var oneByteForAFiveByteTerminal = "ff";
        grant(terminal, AUTHENTICATION_TERMINAL, oneByteForAFiveByteTerminal);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, writeDataGroup22);

        // then
        assertThat(found).isEmpty();
    }

    @Test
    void selectsTheOtherCertificatesIncludingTheX509One_whenExcludingTheRight() {
        // given — only the DV grants the iris right
        var irisRight = "Read DG4 (iris)";
        var fingerprintRightOnly = "01";
        var fingerprintAndIrisRights = "03";
        grant(cvca, INSPECTION_SYSTEM, fingerprintRightOnly);
        grant(dv, INSPECTION_SYSTEM, fingerprintAndIrisRights);
        grant(terminal, INSPECTION_SYSTEM, fingerprintRightOnly);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, FilterConditionOperator.NOT_EQUALS, irisRight);

        // then
        assertThat(found).containsExactlyInAnyOrder(readUuid(x509), readUuid(cvca), readUuid(terminal));
    }

    @Test
    void selectsTheCertificatesGrantingAnyOfTheRights_whenFilteringByRightsOfDifferentTerminalTypes() {
        // given — the CVCA grants the fingerprint right of an inspection system, the terminal the privileged terminal
        // right of an authentication terminal, and the DV neither
        var fingerprintRight = "Read DG3 (fingerprint)";
        var privilegedTerminalRight = "Privileged terminal";
        var fingerprintRightOnly = "01";
        var noRight = "00";
        var privilegedTerminalOnly = "0000000008";
        grant(cvca, INSPECTION_SYSTEM, fingerprintRightOnly);
        grant(dv, INSPECTION_SYSTEM, noRight);
        grant(terminal, AUTHENTICATION_TERMINAL, privilegedTerminalOnly);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, FilterConditionOperator.EQUALS,
                List.of(fingerprintRight, privilegedTerminalRight));

        // then
        assertThat(found).containsExactlyInAnyOrder(readUuid(cvca), readUuid(terminal));
    }

    @Test
    void selectsTheCertificatesGrantingNoneOfTheRights_whenExcludingRightsOfDifferentTerminalTypes() {
        // given — the same arrangement: the DV and the X.509 certificate grant neither right
        var fingerprintRight = "Read DG3 (fingerprint)";
        var privilegedTerminalRight = "Privileged terminal";
        var fingerprintRightOnly = "01";
        var noRight = "00";
        var privilegedTerminalOnly = "0000000008";
        grant(cvca, INSPECTION_SYSTEM, fingerprintRightOnly);
        grant(dv, INSPECTION_SYSTEM, noRight);
        grant(terminal, AUTHENTICATION_TERMINAL, privilegedTerminalOnly);

        // when
        Set<String> found = search(FilterField.CVC_ACCESS_RIGHT, FilterConditionOperator.NOT_EQUALS,
                List.of(fingerprintRight, privilegedTerminalRight));

        // then
        assertThat(found).containsExactlyInAnyOrder(readUuid(x509), readUuid(dv));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void grant(CvcCertificateEntity certificate, String terminalType, String accessRights) {
        certificate.setTerminalType(terminalType);
        certificate.setAccessRights(accessRights);
        certificateRepository.save(certificate);
    }

    private Set<String> search(FilterField field, String value) {
        return search(field, FilterConditionOperator.EQUALS, value);
    }

    private Set<String> search(FilterField field, FilterConditionOperator operator, String value) {
        return search(field, operator, List.of(value));
    }

    private Set<String> search(FilterField field, FilterConditionOperator operator, List<String> values) {
        CertificateSearchRequestDto request = new CertificateSearchRequestDto();
        request.setPageNumber(1);
        request.setItemsPerPage(50);
        request.setFilters(List.of(aPropertyFilter(field, operator, new ArrayList<>(values))));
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
