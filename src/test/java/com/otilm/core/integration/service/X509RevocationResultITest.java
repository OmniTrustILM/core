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
import com.otilm.core.validation.certificate.X509CertificateValidator;
import java.io.IOException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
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
import static com.otilm.api.model.core.certificate.CertificateValidationCheck.SIGNATURE_VERIFICATION;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.EXPIRING;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.FAILED;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.INVALID;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.NOT_CHECKED;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.REVOKED;
import static com.otilm.api.model.core.certificate.CertificateValidationStatus.VALID;
import static com.otilm.core.util.builders.OcspResponseBuilder.anOcspResponse;
import static org.assertj.core.api.Assertions.assertThat;

class X509RevocationResultITest extends BaseSpringBootTest {

    @Autowired
    private CertificateServiceImpl certificateService;

    @Autowired
    private CertificateRepository repository;

    @Autowired
    private X509CertificateValidator validator;

    private WireMockServer server;
    private String baseUrl;
    private Ca issuer;
    private Certificate storedIssuer;

    @BeforeEach
    void trustIssuerAndStartRevocationServices() {
        issuer = PkiFixtures.rootCa("Revocation issuer");
        storedIssuer = trust(issuer);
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
        X509Certificate certificate = PkiFixtures.clientCertificate(issuer, sources);
        Certificate leaf = store(certificate);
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
        X509Certificate certificate = PkiFixtures.clientCertificate(issuer, sources);
        Certificate leaf = store(certificate);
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
        X509Certificate certificate = PkiFixtures
                .clientCertificate(issuer, RevocationSources.ocsp(baseUrl + "/unavailable"));
        Certificate leaf = store(certificate);

        // when
        CertificateValidationResultDto first = certificateService.getCertificateValidationResult(leaf.getSecuredUuid());
        stubOcspAnswer(certificate, "/unavailable", CertificateStatus.GOOD);
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(first.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(first.getResultStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(VALID);
        assertThat(repository.findByUuid(leaf.getUuid()).orElseThrow().getValidationStatus()).isEqualTo(VALID);
    }

    @Test
    void acceptsCertificate_whenNoRevocationSourceIsNamed() throws Exception {
        // given
        Certificate leaf = store(PkiFixtures.clientCertificate(issuer));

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
        Certificate leaf = store(PkiFixtures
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
        Instant insideExpiryWarningPeriod = now.plus(Duration.ofDays(1));
        Certificate leaf = store(PkiFixtures
                .clientCertificate(issuer, sources, now.minus(Duration.ofDays(1)), insideExpiryWarningPeriod));
        Certificate outsideWarningPeriod = store(PkiFixtures.clientCertificate(issuer, sources));
        certificateService.getCertificateValidationResult(outsideWarningPeriod.getSecuredUuid());

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(CERTIFICATE_VALIDITY).getStatus()).isEqualTo(EXPIRING);
        assertThat(result.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(result.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(NOT_CHECKED);
        assertThat(result.getResultStatus()).isEqualTo(FAILED);
        assertThat(repository.findByUuid(outsideWarningPeriod.getUuid()).orElseThrow().getValidationStatus())
                .isEqualTo(FAILED);
        assertThat(repository.findExpiringCertificatesWithoutRenewal()).containsExactly(leaf.getUuid());
    }

    @Test
    void keepsExpiryReminders_whenADiagnosticContainsAnEscapedNullCharacter() {
        // given
        Certificate leaf = store(PkiFixtures.clientCertificate(issuer));
        leaf.setValidationStatus(FAILED);
        String checks = """
                {"certificate_validity":{"status":"expiring"},"ocsp_verification":{"status":"failed","message":"a\\u0000b"}}
                """;
        leaf.setCertificateValidationResult(checks);
        repository.save(leaf);

        // when
        List<UUID> expiring = repository.findExpiringCertificatesWithoutRenewal();

        // then
        assertThat(expiring).containsExactly(leaf.getUuid());
        assertThat(repository.findByUuid(leaf.getUuid()).orElseThrow().getCertificateValidationResult())
                .isEqualTo(checks);
    }

    @ParameterizedTest
    @CsvSource({"-30, -1, EXPIRED, true", "1, 30, INACTIVE, true", "-30, -1, EXPIRED, false", "1, 30, INACTIVE, false"})
    void reportsFailedChain_whenIntermediateValidityMasksInconclusiveRevocation(int startDay, int endDay,
            CertificateValidationStatus expectedValidity, boolean failedOnIntermediate) throws Exception {
        // given
        var now = Instant.now();
        var unavailable = RevocationSources.crl(baseUrl + "/unavailable");
        Ca parent = issuer;
        if (!failedOnIntermediate) {
            parent = PkiFixtures.intermediateCa(issuer, "Parent", unavailable);
            trust(parent);
        }
        Ca intermediate = PkiFixtures
                .intermediateCa(parent, "Intermediate", failedOnIntermediate ? unavailable : RevocationSources.NONE,
                        now.plus(Duration.ofDays(startDay)), now.plus(Duration.ofDays(endDay)));
        Certificate storedIntermediate = trust(intermediate);
        Certificate leaf = store(PkiFixtures.clientCertificate(intermediate));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(repository.findByUuid(storedIntermediate.getUuid()).orElseThrow().getValidationStatus())
                .isEqualTo(expectedValidity);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(FAILED);
    }

    @Test
    void rejectsChain_whenAnExpiredIntermediateIsConfirmedRevoked() throws Exception {
        // given
        Instant now = Instant.now();
        Ca intermediate = PkiFixtures
                .intermediateCa(issuer, "Expired intermediate", RevocationSources.crl(baseUrl + "/issuer"),
                        now.minus(Duration.ofDays(30)), now.minus(Duration.ofDays(1)));
        Certificate storedIntermediate = trust(intermediate);
        Certificate leaf = store(PkiFixtures.clientCertificate(intermediate));
        server
                .stubFor(get(urlEqualTo("/issuer"))
                        .willReturn(aResponse().withBody(PkiFixtures.crl(issuer, intermediate.certificate()))));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        Certificate revoked = repository.findByUuid(storedIntermediate.getUuid()).orElseThrow();
        assertThat(revoked.getValidationStatus()).isEqualTo(CertificateValidationStatus.EXPIRED);
        assertThat(revoked.getState()).isEqualTo(CertificateState.REVOKED);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(INVALID);
        assertThat(result.getResultStatus()).isEqualTo(INVALID);
    }

    @Test
    void reportsFailedChain_whenOnlyTheIntermediateRevocationCheckFails() throws Exception {
        // given
        Ca intermediate = PkiFixtures
                .intermediateCa(issuer, "Intermediate", RevocationSources.crl(baseUrl + "/unavailable"));
        Certificate storedIntermediate = trust(intermediate);
        Certificate leaf = store(PkiFixtures.clientCertificate(intermediate));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(repository.findByUuid(storedIntermediate.getUuid()).orElseThrow().getValidationStatus())
                .isEqualTo(FAILED);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(FAILED);
    }

    @Test
    void keepsTrustedRootValid_whenItsOwnCrlIsUnavailable() throws Exception {
        // given
        Ca root = PkiFixtures.rootCa("Offline root", RevocationSources.crl(baseUrl + "/unavailable"));
        Certificate storedRoot = trust(root);

        // when
        CertificateValidationResultDto rootResult = certificateService
                .getCertificateValidationResult(storedRoot.getSecuredUuid());

        // then
        assertThat(rootResult.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(rootResult.getResultStatus()).isEqualTo(VALID);
    }

    @Test
    void keepsChainValid_whenOnlyTheTrustedRootCrlIsUnavailable() throws Exception {
        // given
        Ca root = PkiFixtures.rootCa("Offline root", RevocationSources.crl(baseUrl + "/unavailable"));
        Certificate storedRoot = trust(root);
        Certificate leaf = store(PkiFixtures.clientCertificate(root));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(repository.findByUuid(storedRoot.getUuid()).orElseThrow().getValidationStatus()).isEqualTo(VALID);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(VALID);
        assertThat(result.getResultStatus()).isEqualTo(VALID);
    }

    @Test
    void rejectsChain_whenRootRevocationCommitsAfterChainLoad() throws Exception {
        // given
        Ca root = PkiFixtures.rootCa("Revalidated root", RevocationSources.crl(baseUrl + "/unavailable"));
        Certificate loadedRoot = trust(root);
        Certificate leaf = store(PkiFixtures.clientCertificate(root));
        Certificate updated = repository.findByUuid(loadedRoot.getUuid()).orElseThrow();
        updated.setState(CertificateState.REVOKED);
        repository.save(updated);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(leaf, loadedRoot), true);

        // then
        assertThat(status).isEqualTo(INVALID);
        Certificate persisted = repository.findByUuid(loadedRoot.getUuid()).orElseThrow();
        assertThat(persisted.getState()).isEqualTo(CertificateState.REVOKED);
        assertThat(persisted.getValidationStatus()).isEqualTo(VALID);
    }

    @Test
    void rejectsChain_whenPreviouslyRevokedRootCrlIsUnavailable() throws Exception {
        // given
        Ca root = PkiFixtures.rootCa("Revoked offline root", RevocationSources.crl(baseUrl + "/unavailable"));
        Certificate storedRoot = trust(root);
        Certificate leaf = store(PkiFixtures.clientCertificate(root));
        storedRoot.setState(CertificateState.REVOKED);
        storedRoot.setValidationStatus(REVOKED);
        repository.save(storedRoot);

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(INVALID);
        assertThat(result.getResultStatus()).isEqualTo(INVALID);
        Certificate afterChildValidation = repository.findByUuid(storedRoot.getUuid()).orElseThrow();
        assertThat(afterChildValidation.getState()).isEqualTo(CertificateState.REVOKED);
        assertThat(afterChildValidation.getValidationStatus()).isEqualTo(VALID);
    }

    @Test
    void rejectsChain_whenTrustedRootListsItselfAsRevoked() throws Exception {
        // given
        Ca root = PkiFixtures.rootCa("Revoked root", RevocationSources.crl(baseUrl + "/root"));
        Certificate storedRoot = trust(root);
        Certificate leaf = store(PkiFixtures.clientCertificate(root));
        server
                .stubFor(get(urlEqualTo("/root"))
                        .willReturn(aResponse().withBody(PkiFixtures.crl(root, root.certificate()))));

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        Certificate revokedRoot = repository.findByUuid(storedRoot.getUuid()).orElseThrow();
        assertThat(revokedRoot.getValidationStatus()).isEqualTo(REVOKED);
        assertThat(revokedRoot.getState()).isEqualTo(CertificateState.REVOKED);
        assertThat(result.getResultStatus()).isEqualTo(INVALID);
    }

    @Test
    void keepsUntrustedIntermediateInvalid_whenItsIssuersRevocationCheckFails() throws Exception {
        // given
        Ca parent = PkiFixtures.intermediateCa(issuer, "Parent", RevocationSources.crl(baseUrl + "/unavailable"));
        Certificate storedParent = trust(parent);
        Ca intermediate = PkiFixtures.intermediateCa(parent, "Untrusted");
        X509CertificateEntity untrusted = X509CertificateEntity
                .from(certificateService.createCertificateEntity(intermediate.certificate()));
        untrusted.setTrustedCa(false);
        repository.save(untrusted);

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(untrusted.getSecuredUuid());

        // then
        assertThat(repository.findByUuid(storedParent.getUuid()).orElseThrow().getValidationStatus()).isEqualTo(FAILED);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(INVALID);
        assertThat(result.getResultStatus()).isEqualTo(INVALID);
    }

    @Test
    void keepsChainFailed_whenTheLeafHasAGoodOcspAnswer() throws Exception {
        // given
        Ca intermediate = PkiFixtures
                .intermediateCa(issuer, "Intermediate", RevocationSources.crl(baseUrl + "/unavailable"));
        trust(intermediate);
        X509Certificate certificate = PkiFixtures
                .clientCertificate(intermediate, RevocationSources.ocsp(baseUrl + "/good"));
        Certificate leaf = store(certificate);
        stubOcspAnswer(intermediate, certificate, "/good", CertificateStatus.GOOD);

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(OCSP_VERIFICATION).getStatus()).isEqualTo(VALID);
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(FAILED);
    }

    @Test
    void keepsInvalidSignatureInvalid_whenRevocationIsInconclusive() throws Exception {
        // given
        Ca otherSigner = PkiFixtures.rootCa("Revocation issuer");
        Certificate leaf = store(
                PkiFixtures.clientCertificate(otherSigner, RevocationSources.crl(baseUrl + "/unavailable")));
        leaf.setIssuerCertificateUuid(storedIssuer.getUuid());
        repository.save(leaf);

        // when
        CertificateValidationResultDto result = certificateService
                .getCertificateValidationResult(leaf.getSecuredUuid());

        // then
        assertThat(result.getValidationChecks().get(CERTIFICATE_CHAIN).getStatus()).isEqualTo(VALID);
        assertThat(result.getValidationChecks().get(SIGNATURE_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(result.getValidationChecks().get(CRL_VERIFICATION).getStatus()).isEqualTo(FAILED);
        assertThat(result.getResultStatus()).isEqualTo(INVALID);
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
        stubOcspAnswer(issuer, certificate, path, answer);
    }

    private void stubOcspAnswer(Ca signer, X509Certificate certificate, String path, CertificateStatus answer)
            throws IOException {
        var request = PkiFixtures.ocspRequest(certificate, signer.certificate());
        var response = anOcspResponse(request, signer.keyPair()).withStatus(answer).build();
        server
                .stubFor(post(urlEqualTo(path))
                        .willReturn(aResponse()
                                .withHeader("Content-Type", "application/ocsp-response")
                                .withBody(response.getEncoded())));
    }
}
