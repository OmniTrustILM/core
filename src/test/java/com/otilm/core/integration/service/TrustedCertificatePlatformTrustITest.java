package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformSource;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.provisioning.ProvisioningApplyResponseDTO;
import com.otilm.core.provisioning.ProvisioningApplyStatusDTO;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.service.trust.BundleCertificate;
import com.otilm.core.service.trust.PlatformApplyResult;
import com.otilm.core.service.trust.PlatformRecord;
import com.otilm.core.service.trust.PlatformTrustManager;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.WireMockPorts;
import com.otilm.core.util.X509ObjectToString;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;

class TrustedCertificatePlatformTrustITest extends BaseSpringBootTest {

    private static final String BASE_PATH = "/api/v1/trusted-certificates";

    @RegisterExtension
    static WireMockExtension wireMockServer = WireMockExtension
            .newInstance()
            .options(wireMockConfig().port(WireMockPorts.PROVISIONING_API))
            .build();

    @Autowired
    private PlatformTrustManager manager;

    private X509Certificate certificate;
    private String pem;
    private String contentBase64;

    @BeforeEach
    void generateCertificate() throws Exception {
        certificate = CertificateGeneratorHelper.generateCACertificate(null, "CN=Platform Trust CA");
        pem = X509ObjectToString.toPem(certificate);
        contentBase64 = Base64.getEncoder().encodeToString(pem.getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void isManaged_whenTheSwitchIsOn() {
        // given — the test configuration sets provisioning.trusted-certificates.enabled

        // when
        boolean managed = manager.isManaged();

        // then
        assertThat(managed).isTrue();
    }

    @Test
    void reportsProvisioningAsTheSource_whenTheSwitchIsOn() {
        // given — the test configuration sets provisioning.trusted-certificates.enabled

        // when
        TrustedCertificatePlatformSource source = manager.source();

        // then
        assertThat(source).isEqualTo(TrustedCertificatePlatformSource.PROVISIONING);
    }

    @Test
    void answersThatPlatformTrustIsNotFromTheDeployment_whenTheSwitchIsOn() {
        // given
        TrustedCertificate platformRow = new TrustedCertificate();
        platformRow.setPlatform(true);

        // when
        boolean fromDeployment = manager.isPlatformTrustFromDeployment(platformRow);

        // then
        assertThat(fromDeployment).isFalse();
    }

    @Test
    void listsNoBundle_whenTheSwitchIsOn() {
        // given — the test configuration sets provisioning.trusted-certificates.enabled

        // when
        List<BundleCertificate> bundle = manager.bundle();

        // then
        assertThat(bundle).isEmpty();
    }

    @Test
    void returnsAPendingRecordForTheSentCertificate_whenCreating() throws Exception {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH)).willReturn(okJson("{\"uuid\":\"p1\"}").withStatus(201)));

        // when
        PlatformRecord created = manager.create(pem);

        // then
        assertThat(created.uuid()).isEqualTo("p1");
        assertThat(created.fingerprintSha256()).isEqualTo(CertificateUtil.getThumbprint(certificate));
        assertThat(created.state()).isEqualTo(TrustedCertificatePlatformState.PENDING);
    }

    @Test
    void defersTheDeployment_whenCreating() {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH)).willReturn(okJson("{\"uuid\":\"p1\"}").withStatus(201)));

        // when
        manager.create(pem);

        // then
        wireMockServer
                .verify(postRequestedFor(urlPathEqualTo(BASE_PATH)).withQueryParam("deferApply", equalTo("true")));
    }

    @Test
    void adoptsTheExistingRecordByFingerprint_whenCreateConflicts() {
        // given
        wireMockServer
                .stubFor(post(urlPathEqualTo(BASE_PATH))
                        .willReturn(aResponse()
                                .withStatus(409)
                                .withHeader("Content-Type", "application/json")
                                .withBody("{\"error\":\"Certificate already exists\",\"uuid\":\"p1\"}")));
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[" + buildListItemJson("p1", "applied") + "]")));

        // when
        PlatformRecord adopted = manager.create(pem);

        // then
        assertThat(adopted.uuid()).isEqualTo("p1");
        assertThat(adopted.state()).isEqualTo(TrustedCertificatePlatformState.APPLIED);
    }

    @ParameterizedTest
    @MethodSource("statusesOfProvisioningWithoutApply")
    void reportsApplyAsNotSupportedWithoutRetry_whenOlderProvisioningHasNoApply(int status) {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH + "/apply")).willReturn(aResponse().withStatus(status)));

        // when
        PlatformApplyResult result = manager.apply();

        // then
        assertThat(result.outcome()).isEqualTo(PlatformApplyResult.Outcome.NOT_SUPPORTED);
        assertThat(result.deployment()).isNull();
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(BASE_PATH + "/apply")));
    }

    @Test
    void reportsNothingToApply_whenProvisioningAnswersNoContent() {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH + "/apply")).willReturn(aResponse().withStatus(204)));

        // when
        PlatformApplyResult result = manager.apply();

        // then
        assertThat(result.outcome()).isEqualTo(PlatformApplyResult.Outcome.NOTHING_TO_APPLY);
    }

    @Test
    void returnsTheDeployment_whenApplyStartsOne() {
        // given
        wireMockServer
                .stubFor(post(urlPathEqualTo(BASE_PATH + "/apply"))
                        .willReturn(okJson("{\"deploymentId\":42,\"configurationVersion\":\"v7\"}").withStatus(202)));

        // when
        PlatformApplyResult result = manager.apply();

        // then
        assertThat(result.outcome()).isEqualTo(PlatformApplyResult.Outcome.DEPLOYING);
        assertThat(result.deployment()).isEqualTo(new ProvisioningApplyResponseDTO(42, "v7"));
    }

    @Test
    void returnsNoStatus_whenOlderProvisioningHasNoApply() {
        // given
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH + "/apply")).willReturn(aResponse().withStatus(404)));

        // when
        Optional<ProvisioningApplyStatusDTO> status = manager.applyStatus();

        // then
        assertThat(status).isEmpty();
    }

    @Test
    void mapsAMissingStateToUnknownWithAReason_whenListing() {
        // given
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[{\"uuid\":\"p1\",\"certificateContent\":\"" + contentBase64 + "\"}]")));

        // when
        List<PlatformRecord> listed = manager.list();

        // then
        assertThat(listed).singleElement().satisfies(item -> {
            assertThat(item.state()).isEqualTo(TrustedCertificatePlatformState.UNKNOWN);
            assertThat(item.message()).isEqualTo("Platform reports no state");
        });
    }

    @Test
    void mapsRemovalFailed_whenListing() {
        // given
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[" + buildListItemJson("p1", "removalFailed") + "]")));

        // when
        List<PlatformRecord> listed = manager.list();

        // then
        assertThat(listed).singleElement().satisfies(item -> {
            assertThat(item.state()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
            assertThat(item.message()).isNull();
        });
    }

    @Test
    void mapsAStateIlmDoesNotKnowToUnknownWithAReason_whenListing() {
        // given
        String newerProvisioningState = "rollingBack";
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[" + buildListItemJson("p1", newerProvisioningState) + "]")));

        // when
        List<PlatformRecord> listed = manager.list();

        // then
        assertThat(listed).singleElement().satisfies(item -> {
            assertThat(item.state()).isEqualTo(TrustedCertificatePlatformState.UNKNOWN);
            assertThat(item.message()).isEqualTo("Platform reports a state ILM does not know");
        });
    }

    @Test
    void listsItemsWithoutAFingerprint_whenTheirContentIsNotACertificate() {
        // given
        String malformedPem = Base64
                .getEncoder()
                .encodeToString("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"
                        .getBytes(StandardCharsets.US_ASCII));
        String notACertificate = Base64.getEncoder().encodeToString("plain text".getBytes(StandardCharsets.US_ASCII));
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[" + buildListItemJson("p1", "applied") + ","
                                + "{\"uuid\":\"p2\",\"certificateContent\":\"" + malformedPem
                                + "\",\"state\":\"applied\"}," + "{\"uuid\":\"p3\",\"certificateContent\":\""
                                + notACertificate + "\",\"state\":\"applied\"}]")));

        // when
        List<PlatformRecord> listed = manager.list();

        // then
        assertThat(listed).extracting(PlatformRecord::uuid).containsExactly("p1", "p2", "p3");
        assertThat(listed.get(0).fingerprintSha256()).isNotNull();
        assertThat(listed.get(1).fingerprintSha256()).isNull();
        assertThat(listed.get(2).fingerprintSha256()).isNull();
    }

    @Test
    void defersTheDeployment_whenDeleting() {
        // given
        wireMockServer.stubFor(delete(urlPathEqualTo(BASE_PATH + "/p1")).willReturn(aResponse().withStatus(204)));

        // when
        manager.delete("p1");

        // then
        wireMockServer
                .verify(deleteRequestedFor(urlPathEqualTo(BASE_PATH + "/p1"))
                        .withQueryParam("deferApply", equalTo("true")));
    }

    @Test
    void treatsNotFoundAsDone_whenDeleting() {
        // given
        wireMockServer.stubFor(delete(urlPathEqualTo(BASE_PATH + "/p1")).willReturn(aResponse().withStatus(404)));

        // when
        manager.delete("p1");

        // then
        wireMockServer.verify(deleteRequestedFor(urlPathEqualTo(BASE_PATH + "/p1")));
    }

    @Test
    void throwsProvisioningException_whenListingFails() {
        // given
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(500)));

        // when
        ThrowingCallable list = () -> manager.list();

        // then
        assertThatThrownBy(list).isInstanceOf(ProvisioningException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private String buildListItemJson(String uuid, String state) {
        return "{\"uuid\":\"%s\",\"certificateContent\":\"%s\",\"state\":\"%s\"}".formatted(uuid, contentBase64, state);
    }

    private static Stream<Named<Integer>> statusesOfProvisioningWithoutApply() {
        return Stream.of(named("no route matches the path", 404), named("the path matches a route without POST", 405));
    }
}
