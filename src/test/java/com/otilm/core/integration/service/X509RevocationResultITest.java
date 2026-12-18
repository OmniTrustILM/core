package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationResultDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.PkiFixtures.Ca;
import com.otilm.core.util.PkiFixtures.RevocationSources;
import java.io.IOException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.otilm.api.model.core.certificate.CertificateValidationCheck.CERTIFICATE_CHAIN;
import static com.otilm.api.model.core.certificate.CertificateValidationCheck.CERTIFICATE_VALIDITY;
import static com.otilm.api.model.core.certificate.CertificateValidationCheck.CRL_VERIFICATION;
import static com.otilm.api.model.core.certificate.CertificateValidationCheck.OCSP_VERIFICATION;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.EXPIRING;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.FAILED;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.NOT_CHECKED;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.VALID;
import static com.otilm.core.util.builders.OcspResponseBuilder.anOcspResponse;
import static org.assertj.core.api.Assertions.assertThat;

class X509RevocationResultITest extends BaseSpringBootTest {

    @Autowired
    private CertificateServiceImpl certificateService;

    @Autowired
    private CertificateRepository repository;

    private WireMockServer server;
    private String baseUrl;
    private Ca issuer;

    @BeforeEach
    void trustIssuerAndStartRevocationServices() {
        issuer = PkiFixtures.rootCa("Revocation issuer");
        trust(issuer);
        server = LoopbackWireMock.start();
        baseUrl = LoopbackWireMock.url(server);
        server.stubFor(get(urlEqualTo("/unavailable")).willReturn(aResponse().withStatus(503)));
        server.stubFor(post(urlEqualTo("/unavailable")).willReturn(aResponse().withStatus(503)));
    }

    @AfterEach
    void stopRevocationServices() {
        server.stop();
    }

    @ParameterizedTest
    @CsvSource({
            "unavailable, unavailable, FAILED,  FAILED,  FAILED,  ISSUED",
            "unknown,     unavailable, FAILED,  FAILED,  FAILED,  ISSUED",
            "good,        unavailable, VALID,   FAILED,  VALID,   ISSUED",
            "unavailable, current,     FAILED,  VALID,   VALID,   ISSUED",
            "revoked,     unavailable, REVOKED, FAILED,  REVOKED, REVOKED",
            "good,        listed,      VALID,   REVOKED, REVOKED, REVOKED",
            "revoked,     current,     REVOKED, VALID,   REVOKED, REVOKED"})
    void storesTheCombinedResult_whenBothSourcesAreNamed(String ocsp, String crl,
            CertificateValidationStatus expectedOcsp, CertificateValidationStatus expectedCrl,
            CertificateValidationStatus expectedOverall, CertificateState expectedState) throws Exception {
        // given
        var sources = RevocationSources.ocspAndCrl(baseUrl + "/" + ocsp, baseUrl + "/" + crl);
        var certificate = PkiFixtures.clientCertificate(issuer, sources);
        var leaf = store(certificate);
        stubOcspAnswers(certificate);
        server.stubFor(get(urlEqualTo("/current")).willReturn(aResponse().withBody(PkiFixtures.crl(issuer))));
        server
                .stubFor(get(urlEqualTo("/listed"))
                        .willReturn(aResponse().withBody(PkiFixtures.crl(issuer, certificate))));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(expectedOcsp);
        assertThat(result.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(expectedCrl);
        assertThat(result.getResultStatus()).isEqualTo(expectedOverall);
        Certificate stored = repository.findByUuid(leaf.getUuid()).orElseThrow();
        assertThat(stored.getValidationStatus()).isEqualTo(expectedOverall);
        assertThat(stored.getState()).isEqualTo(expectedState);
    }

    @ParameterizedTest
    @CsvSource({
            "unavailable, good, VALID",
            "good, unavailable, VALID",
            "good, unknown, VALID",
            "unknown, good, VALID",
            "good, revoked, REVOKED"})
    void combinesAllAnswers_whenSeveralOcspRespondersAreNamed(String first, String second,
            CertificateValidationStatus expected) throws Exception {
        // given
        var responders = List.of(baseUrl + "/" + first, baseUrl + "/" + second);
        var sources = new RevocationSources(responders, List.of(), List.of(), List.of(), List.of(), List.of());
        var certificate = PkiFixtures.clientCertificate(issuer, sources);
        var leaf = store(certificate);
        stubOcspAnswers(certificate);

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(expected);
        assertThat(result.getResultStatus()).isEqualTo(expected);
    }

    @Test
    void recoversFromFailedValidation_whenTheOnlyResponderReturns() throws Exception {
        // given
        var certificate = PkiFixtures.clientCertificate(issuer, RevocationSources.ocsp(baseUrl + "/unavailable"));
        var leaf = store(certificate);
        var first = certificateService.getCertificateValidationResult(leaf.getSecuredUuid());
        assertThat(first.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(first.getResultStatus()).isEqualTo(FAILED);
        stubOcspAnswer(certificate, "/unavailable", CertificateStatus.GOOD);

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getResultStatus()).isEqualTo(VALID);
        assertThat(repository.findByUuid(leaf.getUuid()).orElseThrow().getValidationStatus()).isEqualTo(VALID);
    }

    @Test
    void acceptsCertificate_whenNoRevocationSourceIsNamed() throws Exception {
        // given
        var leaf = store(PkiFixtures.clientCertificate(issuer));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(NOT_CHECKED);
        assertThat(result.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(NOT_CHECKED);
        assertThat(result.getResultStatus()).isEqualTo(VALID);
    }

    @ParameterizedTest
    @CsvSource({"-30, -1, EXPIRED", "1, 30, INACTIVE"})
    void keepsValidityPeriodResult_whenRevocationIsInconclusive(int startDay, int endDay,
            CertificateValidationStatus expected) throws Exception {
        // given
        var now = Instant.now();
        var sources = RevocationSources.crl(baseUrl + "/unavailable");
        var leaf = store(PkiFixtures
                .clientCertificate(issuer, sources, now.plus(Duration.ofDays(startDay)),
                        now.plus(Duration.ofDays(endDay))));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(expected);
    }

    @Test
    void keepsExpiryReminder_whenTheOnlyCrlCannotBeRead() throws Exception {
        // given
        var now = Instant.now();
        var sources = RevocationSources.crl(baseUrl + "/unavailable");
        var leaf = store(PkiFixtures
                .clientCertificate(issuer, sources, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(1))));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(CERTIFICATE_VALIDITY).getStatus()).isEqualTo(EXPIRING);
        assertThat(result.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(result.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(NOT_CHECKED);
        assertThat(result.getResultStatus()).isEqualTo(FAILED);
        assertThat(repository.findExpiringCertificatesWithoutRenewal()).containsExactly(leaf.getUuid());
    }

    @Test
    void reportsFailedChain_whenOnlyTheIntermediateRevocationCheckFails() throws Exception {
        // given
        var intermediate = PkiFixtures
                .intermediateCa(issuer, "Intermediate", RevocationSources.crl(baseUrl + "/unavailable"));
        var ca = trust(intermediate);
        var leaf = store(PkiFixtures.clientCertificate(intermediate));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(repository.findByUuid(ca.getUuid()).orElseThrow().getValidationStatus()).isEqualTo(FAILED);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(FAILED);
        assertThat(repository.findExpiringCertificatesWithoutRenewal()).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Certificate trust(Ca ca) {
        var entity = X509CertificateEntity.from(certificateService.createCertificateEntity(ca.certificate()));
        entity.setTrustedCa(true);
        return repository.save(entity);
    }

    private Certificate store(X509Certificate certificate) {
        return repository.save(certificateService.createCertificateEntity(certificate));
    }

    private void stubOcspAnswers(X509Certificate certificate) throws IOException {
        stubOcspAnswer(certificate, "/good", CertificateStatus.GOOD);
        stubOcspAnswer(certificate, "/unknown", new UnknownStatus());
        stubOcspAnswer(certificate, "/revoked", new RevokedStatus(new Date(), CRLReason.keyCompromise));
    }

    private void stubOcspAnswer(X509Certificate certificate, String path, CertificateStatus answer) throws IOException {
        var request = PkiFixtures.ocspRequest(certificate, issuer.certificate());
        var response = anOcspResponse(request, issuer.keyPair()).withStatus(answer).build();
        server
                .stubFor(post(urlEqualTo(path))
                        .willReturn(aResponse()
                                .withHeader("Content-Type", "application/ocsp-response")
                                .withBody(response.getEncoded())));
    }
}
