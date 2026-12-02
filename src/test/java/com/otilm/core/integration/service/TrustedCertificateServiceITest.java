package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateRequestDto;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.provisioning.TrustedCertificateProvisioningDTO;
import com.otilm.core.provisioning.TrustedCertificateProvisioningRequestDTO;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.TrustedCertificateExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.WireMockPorts;
import java.time.LocalDateTime;
import java.time.Month;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TrustedCertificateServiceITest extends BaseSpringBootTest {

    private static final String TEST_UUID = "abfbc322-29e1-11ed-a261-0242ac120002";
    private static final String TEST_CERTIFICATE_CONTENT = Base64
            .getEncoder()
            .encodeToString("test-certificate-content".getBytes());
    private static final String TRUSTED_CERTIFICATE_JSON = """
            {
                "uuid": "%s",
                "certificateContent": "%s",
                "issuer": "CN=Test CA",
                "san": "DNS:example.com",
                "serialNumber": "1234567890",
                "subject": "CN=example.com",
                "thumbprint": "AB:CD:EF:12:34:56",
                "notBefore": "2024-01-01T00:00:00",
                "notAfter": "2025-12-31T23:59:59"
            }
            """.formatted(TEST_UUID, TEST_CERTIFICATE_CONTENT);

    private static final String TRUSTED_CERTIFICATE_LIST_JSON = "[" + TRUSTED_CERTIFICATE_JSON + "]";

    @RegisterExtension
    static WireMockExtension wireMockServer = WireMockExtension
            .newInstance()
            .options(wireMockConfig().port(WireMockPorts.PROVISIONING_API))
            .build();

    @Autowired
    private TrustedCertificateExternalService trustedCertificateService;

    @Test
    void testListTrustedCertificates_success() {
        wireMockServer
                .stubFor(get(urlPathEqualTo("/api/v1/trusted-certificates"))
                        .willReturn(aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(TRUSTED_CERTIFICATE_LIST_JSON)));

        List<TrustedCertificateDto> certificates = trustedCertificateService.listTrustedCertificates();

        assertNotNull(certificates);
        assertEquals(1, certificates.size());
        TrustedCertificateDto dto = certificates.getFirst();
        assertEquals(TEST_UUID, dto.getUuid());
        assertEquals("CN=Test CA", dto.getIssuer());
        assertEquals("CN=example.com", dto.getSubject());
    }

    @Test
    void testListTrustedCertificates_emptyList() {
        wireMockServer
                .stubFor(get(urlPathEqualTo("/api/v1/trusted-certificates"))
                        .willReturn(aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[]")));

        List<TrustedCertificateDto> certificates = trustedCertificateService.listTrustedCertificates();

        assertNotNull(certificates);
        assertTrue(certificates.isEmpty());
    }

    @Test
    void testListTrustedCertificates_apiFails() {
        wireMockServer
                .stubFor(get(urlPathEqualTo("/api/v1/trusted-certificates"))
                        .willReturn(aResponse().withStatus(500).withBody("Internal Server Error")));

        ProvisioningException exception = assertThrows(ProvisioningException.class,
                () -> trustedCertificateService.listTrustedCertificates());

        assertTrue(exception.getMessage().contains("Failed to list trusted certificates"));
    }

    @Test
    void testGetTrustedCertificate_success() throws NotFoundException {
        wireMockServer
                .stubFor(get(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .willReturn(aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(TRUSTED_CERTIFICATE_JSON)));

        TrustedCertificateDto dto = trustedCertificateService.getTrustedCertificate(SecuredUUID.fromString(TEST_UUID));

        assertNotNull(dto);
        assertEquals(TEST_UUID, dto.getUuid());
        assertEquals("CN=Test CA", dto.getIssuer());
        assertEquals("CN=example.com", dto.getSubject());
        assertEquals("DNS:example.com", dto.getSan());
        assertEquals("1234567890", dto.getSerialNumber());
        assertEquals("AB:CD:EF:12:34:56", dto.getThumbprint());
    }

    @Test
    void testGetTrustedCertificate_notFound() {
        wireMockServer
                .stubFor(get(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .willReturn(aResponse().withStatus(404).withBody("Not Found")));

        assertThrows(NotFoundException.class,
                () -> trustedCertificateService.getTrustedCertificate(SecuredUUID.fromString(TEST_UUID)));
    }

    @Test
    void testGetTrustedCertificate_apiFails() {
        wireMockServer
                .stubFor(get(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .willReturn(aResponse().withStatus(500).withBody("Internal Server Error")));

        var securedUuid = SecuredUUID.fromString(TEST_UUID);
        ProvisioningException exception = assertThrows(ProvisioningException.class,
                () -> trustedCertificateService.getTrustedCertificate(securedUuid));

        assertTrue(exception.getMessage().contains("Failed to get trusted certificate"));
    }

    @Test
    void createsTheRecordWithoutDeferringTheDeployment_whenCalledThroughTheV1Api() {
        // given
        wireMockServer
                .stubFor(post(urlPathEqualTo("/api/v1/trusted-certificates"))
                        .willReturn(aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(TRUSTED_CERTIFICATE_JSON)));
        var request = new TrustedCertificateRequestDto();
        request.setCertificateContent(Base64.getDecoder().decode(TEST_CERTIFICATE_CONTENT));

        // when
        TrustedCertificateDto created = trustedCertificateService.createTrustedCertificate(request);

        // then
        assertThat(created.getUuid()).isEqualTo(TEST_UUID);
        assertThat(created.getIssuer()).isEqualTo("CN=Test CA");
        assertThat(created.getSubject()).isEqualTo("CN=example.com");
        wireMockServer
                .verify(postRequestedFor(urlPathEqualTo("/api/v1/trusted-certificates"))
                        .withHeader("Content-Type", containing("application/json"))
                        .withQueryParam("deferApply", equalTo("false")));
    }

    @Test
    void testCreateTrustedCertificate_apiFails() {
        wireMockServer
                .stubFor(post(urlPathEqualTo("/api/v1/trusted-certificates"))
                        .willReturn(aResponse().withStatus(500).withBody("Internal Server Error")));

        TrustedCertificateRequestDto request = new TrustedCertificateRequestDto();
        request.setCertificateContent(Base64.getDecoder().decode(TEST_CERTIFICATE_CONTENT));

        ProvisioningException exception = assertThrows(ProvisioningException.class,
                () -> trustedCertificateService.createTrustedCertificate(request));

        assertTrue(exception.getMessage().contains("Failed to create trusted certificate"));
    }

    @Test
    void deletesTheRecordWithoutDeferringTheDeployment_whenCalledThroughTheV1Api() throws Exception {
        // given
        wireMockServer
                .stubFor(delete(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .willReturn(aResponse().withStatus(204)));

        // when
        trustedCertificateService.deleteTrustedCertificate(SecuredUUID.fromString(TEST_UUID));

        // then
        wireMockServer
                .verify(deleteRequestedFor(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .withQueryParam("deferApply", equalTo("false")));
    }

    @Test
    void testDeleteTrustedCertificate_notFound() {
        wireMockServer
                .stubFor(delete(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .willReturn(aResponse().withStatus(404).withBody("Not Found")));

        assertThrows(NotFoundException.class,
                () -> trustedCertificateService.deleteTrustedCertificate(SecuredUUID.fromString(TEST_UUID)));
    }

    @Test
    void testDeleteTrustedCertificate_apiFails() {
        wireMockServer
                .stubFor(delete(urlPathEqualTo("/api/v1/trusted-certificates/" + TEST_UUID))
                        .willReturn(aResponse().withStatus(500).withBody("Internal Server Error")));

        var securedUuid = SecuredUUID.fromString(TEST_UUID);
        ProvisioningException exception = assertThrows(ProvisioningException.class,
                () -> trustedCertificateService.deleteTrustedCertificate(securedUuid));

        assertTrue(exception.getMessage().contains("Failed to delete trusted certificate"));
    }

    // ---------- DTO contract tests ----------
    // The records below override equals/hashCode/toString to handle their byte[] field
    // by content rather than by reference. These tests lock in that contract so a future
    // "simplification" that drops the overrides cannot silently reintroduce reference
    // equality on the certificate bytes (Sonar rule java:S6218).

    @Test
    void testProvisioningDTO_equalsAndHashCode_useByteArrayContent() {
        byte[] contentA1 = "cert-A".getBytes();
        byte[] contentA2 = "cert-A".getBytes(); // distinct array instance, same content
        byte[] contentB = "cert-B".getBytes();
        LocalDateTime notBefore = LocalDateTime.of(2024, Month.JANUARY, 1, 0, 0);
        LocalDateTime notAfter = LocalDateTime.of(2025, Month.DECEMBER, 31, 23, 59);

        TrustedCertificateProvisioningDTO a1 = new TrustedCertificateProvisioningDTO(TEST_UUID, contentA1, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", notBefore, notAfter, null, null);
        TrustedCertificateProvisioningDTO a2 = new TrustedCertificateProvisioningDTO(TEST_UUID, contentA2, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", notBefore, notAfter, null, null);
        TrustedCertificateProvisioningDTO b = new TrustedCertificateProvisioningDTO(TEST_UUID, contentB, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", notBefore, notAfter, null, null);

        assertEquals(a1, a2, "records with structurally identical bytes must compare equal");
        assertEquals(a1.hashCode(), a2.hashCode(), "structural equality requires equal hash codes");
        assertNotEquals(a1, b, "differing certificate bytes must produce non-equal records");
        assertNotEquals(a1.hashCode(), b.hashCode(), "differing bytes must drive a different hash");
    }

    @Test
    void testProvisioningDTO_equals_detectsNonArrayFieldDifferences() {
        byte[] content = "cert".getBytes();
        TrustedCertificateProvisioningDTO base = new TrustedCertificateProvisioningDTO(TEST_UUID, content, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", null, null, null, null);
        TrustedCertificateProvisioningDTO differentUuid = new TrustedCertificateProvisioningDTO(
                "00000000-0000-0000-0000-000000000000", content, "CN=CA", "DNS:x", "1", "CN=x", "AB:CD", null, null,
                null, null);

        assertNotEquals(base, differentUuid);
    }

    @Test
    void testProvisioningDTO_equals_handlesNullAndForeignTypes() {
        TrustedCertificateProvisioningDTO dto = new TrustedCertificateProvisioningDTO(TEST_UUID, "cert".getBytes(), "i",
                "s", "n", "su", "th", null, null, null, null);

        assertNotEquals(null, dto);
        assertNotEquals("not-a-dto", dto);
    }

    @Test
    void testProvisioningDTO_toString_rendersByteArrayLengthInsteadOfRawBytes() {
        byte[] content = new byte[1216];
        TrustedCertificateProvisioningDTO dto = new TrustedCertificateProvisioningDTO(TEST_UUID, content, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", null, null, null, null);

        String s = dto.toString();
        assertTrue(s.contains("byte[1216]"), "toString should render the byte[] length, was: " + s);
        assertFalse(s.contains("[B@"), "toString must not leak the default Object[] representation");
        assertTrue(s.contains(TEST_UUID), "toString should include other fields");
    }

    @Test
    void testProvisioningRequestDTO_equalsAndHashCode_useByteArrayContent() {
        TrustedCertificateProvisioningRequestDTO r1 = new TrustedCertificateProvisioningRequestDTO("cert".getBytes());
        TrustedCertificateProvisioningRequestDTO r2 = new TrustedCertificateProvisioningRequestDTO("cert".getBytes());
        TrustedCertificateProvisioningRequestDTO r3 = new TrustedCertificateProvisioningRequestDTO("other".getBytes());

        assertEquals(r1, r2);
        assertEquals(r1.hashCode(), r2.hashCode());
        assertNotEquals(r1, r3);
        assertNotEquals(r1.hashCode(), r3.hashCode());
        assertNotEquals(null, r1);
    }

    @Test
    void testProvisioningRequestDTO_toString_rendersByteArrayLength() {
        TrustedCertificateProvisioningRequestDTO request = new TrustedCertificateProvisioningRequestDTO(new byte[42]);

        String s = request.toString();
        assertTrue(s.contains("byte[42]"), "toString should render the byte[] length, was: " + s);
        assertFalse(s.contains("[B@"), "toString must not leak the default Object[] representation");
    }
}
