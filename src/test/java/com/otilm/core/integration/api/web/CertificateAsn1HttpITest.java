package com.otilm.core.integration.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CvcFixtures;
import com.otilm.core.util.PkiFixtures;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@AutoConfigureMockMvc
class CertificateAsn1HttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CertificateContentRepository certificateContentRepository;

    @Test
    void returnsOnlyTheCertificateStructure_whenNoRequestIsStored() throws Exception {
        // given
        byte[] der = PkiFixtures.rootCa("CN=asn1 root").certificate().getEncoded();
        Certificate certificate = store(aCertificate().withState(CertificateState.ISSUED).build(), der);

        // when
        MockHttpServletResponse response = readAsn1(certificate.getUuid());

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
        Map<String, Object> body = JsonPath.read(response.getContentAsString(), "$");
        assertThat(body).containsOnlyKeys("certificate");
        assertThat(JsonPath.<List<String>>read(body, "$.certificate..name")).contains("Common Name");
        assertThat(JsonPath.<List<String>>read(body, "$.certificate..value")).contains("2.5.4.3", "CN=asn1 root");
    }

    @Test
    void answersNotFound_whenTheCertificateIsUnknown() throws Exception {
        // given
        UUID unknown = UUID.randomUUID();

        // when
        MockHttpServletResponse response = readAsn1(unknown);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.NOT_FOUND.value());
    }

    @Test
    void answersUnprocessable_whenTheTypeHasNoAsn1View() throws Exception {
        // given
        CvcCertificateEntity cvc = new CvcCertificateEntity();
        cvc.setState(CertificateState.ISSUED);
        cvc.setValidationStatus(CertificateValidationStatus.NOT_CHECKED);
        Certificate certificate = store(cvc, CvcFixtures.read("cvca.cvc-der"));

        // when
        MockHttpServletResponse response = readAsn1(certificate.getUuid());

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(response.getContentAsString()).contains("of type CVC");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Certificate store(Certificate certificate, byte[] der) {
        String content = Base64.getEncoder().encodeToString(der);
        certificate
                .setCertificateContent(
                        certificateContentRepository.save(aCertificateContent().withContent(content).build()));
        return certificateRepository.save(certificate);
    }

    private MockHttpServletResponse readAsn1(UUID certificateUuid) throws Exception {
        return mockMvc.perform(get("/v1/certificates/{uuid}/asn1", certificateUuid)).andReturn().getResponse();
    }
}
