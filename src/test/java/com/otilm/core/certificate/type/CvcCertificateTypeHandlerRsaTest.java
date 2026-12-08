package com.otilm.core.certificate.type;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.util.CvcFixtures;
import com.otilm.core.util.CvcMutatedFixtures;
import java.security.KeyPair;
import java.util.List;
import java.util.Optional;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

class CvcCertificateTypeHandlerRsaTest {

    private static final String SHA256_RSA_KEY_OID = "0.4.0.127.0.7.2.2.2.1.2";
    private static final String SHA256_RSA = "SHA256withRSA";
    private static final KeyPair RSA_2048 = CvcMutatedFixtures.newRsaKeyPair(2048);
    private static final KeyPair ANOTHER_RSA_2048 = CvcMutatedFixtures.newRsaKeyPair(2048);

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();

    @Test
    void acceptsASelfSignedCvcaWithoutDomainParameters_whenItsKeyIsAnRsaKey() {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca(SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048);

        // when
        Optional<ParsedCertificate> parsed = handler.parseCertificate(content);

        // then
        assertThat(parsed).isPresent();
    }

    @Test
    void stampsTheAlgorithmKeySizeAndSignatureOfTheRsaKey_whenAnRsaCvcaIsIssued() {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca(SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048);
        ParsedCertificate cvca = handler.parseCertificate(content).orElseThrow();
        int modulusBits = 2048;

        // when
        CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), cvca);

        // then
        assertThat(stamped.getPublicKeyAlgorithm()).isEqualTo("RSA");
        assertThat(stamped.getKeySize()).isEqualTo(modulusBits);
        assertThat(stamped.getSubjectType()).isEqualTo(CertificateSubjectType.ROOT_CA);
        assertThat(stamped.getSignatureAlgorithm()).isEqualTo(SHA256_RSA);
        assertThat(stamped.getPublicKeyFingerprint()).isNotBlank();
    }

    @Test
    void storesTheRsaAlgorithmAndTheSignatureName_whenARequestWithAnRsaKeyIsStored() {
        // given
        byte[] content = CvcMutatedFixtures.rsaRequest("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048);
        ParsedRequest request = handler.parseRequest(content).orElseThrow();

        // when
        CertificateRequestEntity stored = handler.newCertificateRequest(request);

        // then
        assertThat(stored.getPublicKeyAlgorithm()).isEqualTo("RSA");
        assertThat(stored.getSignatureAlgorithm()).isEqualTo(SHA256_RSA);
    }

    @Test
    void verifiesTheSignatureOfARequest_whenItIsSignedWithItsRsaKey() {
        // given
        byte[] content = CvcMutatedFixtures.rsaRequest("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048);

        ParsedRequest request = handler.parseRequest(content).orElseThrow();

        // when
        boolean verified = handler.verifySignature(request, null);

        // then
        assertThat(verified).isTrue();
    }

    @Test
    void refusesTheSignatureOfARequest_whenItsRsaSignatureIsDamaged() {
        // given
        byte[] content = CvcMutatedFixtures.rsaRequest("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048);
        content[content.length - 1] ^= 0x01;
        ParsedRequest request = handler.parseRequest(content).orElseThrow();

        // when
        boolean verified = handler.verifySignature(request, null);

        // then
        assertThat(verified).isFalse();
    }

    @Test
    void passesTheIssuerCheck_whenARequestWithAnRsaKeyIsMadeForAnRsaCvca() {
        // given
        ParsedRequest request = handler
                .parseRequest(
                        CvcMutatedFixtures.rsaRequest("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048))
                .orElseThrow();
        List<ParsedCertificate> chain = List
                .of(handler
                        .parseCertificate(
                                CvcMutatedFixtures.selfSignedRsaCvca(SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048))
                        .orElseThrow());

        // when
        Throwable thrown = catchThrowable(() -> handler.checkRequestForIssuer(request, chain));

        // then
        assertThat(thrown).isNull();
    }

    @Test
    void refusesTheRequest_whenItsRsaKeyIsMadeForAnEllipticCurveCvca() {
        // given
        ParsedRequest request = handler
                .parseRequest(
                        CvcMutatedFixtures.rsaRequest("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048))
                .orElseThrow();
        List<ParsedCertificate> chain = List
                .of(handler.parseCertificate(CvcFixtures.read("cvca.cvc-der")).orElseThrow());

        // when
        ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, chain);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("domain parameters");
    }

    @Test
    void acceptsTheRenewal_whenTheRequestCarriesTheRsaKeyOfTheCertificate() {
        // given
        ParsedCertificate current = parseRsaCertificateOfTheRequestHolder(RSA_2048);
        ParsedRequest request = parseRsaRequestFor(RSA_2048);

        // when
        Throwable thrown = catchThrowable(() -> handler.requireSameKey(request, current));

        // then
        assertThat(thrown).isNull();
    }

    @Test
    void acceptsTheRenewal_whenTheRequestWritesTheRsaKeyOfTheCertificateWithLeadingZeroes() {
        // given
        ParsedCertificate current = parseRsaCertificateOfTheRequestHolder(RSA_2048);
        ParsedRequest request = handler
                .parseRequest(CvcMutatedFixtures
                        .rsaRequestWithLeadingZeroes("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048))
                .orElseThrow();

        // when
        Throwable thrown = catchThrowable(() -> handler.requireSameKey(request, current));

        // then
        assertThat(thrown).isNull();
    }

    @Test
    void refusesTheRenewal_whenTheRequestCarriesAnotherRsaKey() {
        // given
        ParsedCertificate current = parseRsaCertificateOfTheRequestHolder(RSA_2048);
        ParsedRequest request = parseRsaRequestFor(ANOTHER_RSA_2048);

        // when
        ThrowingCallable checking = () -> handler.requireSameKey(request, current);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("does not match");
    }

    @Test
    void acceptsTheRekey_whenTheRequestCarriesANewRsaKeyForTheSameHolder() {
        // given
        ParsedCertificate current = parseRsaCertificateOfTheRequestHolder(RSA_2048);
        ParsedRequest request = parseRsaRequestFor(ANOTHER_RSA_2048);

        // when
        Throwable thrown = catchThrowable(() -> handler.checkRekeyRequest(request, current));

        // then
        assertThat(thrown).isNull();
    }

    @Test
    void refusesTheRekey_whenTheRequestReusesTheRsaKeyOfTheCertificate() {
        // given
        ParsedCertificate current = parseRsaCertificateOfTheRequestHolder(RSA_2048);
        ParsedRequest request = parseRsaRequestFor(RSA_2048);

        // when
        ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("same");
    }

    @Test
    void refusesTheRekey_whenTheRequestReusesTheRsaKeyWrittenWithLeadingZeroes() {
        // given
        ParsedCertificate current = parseRsaCertificateOfTheRequestHolder(RSA_2048);
        ParsedRequest request = handler
                .parseRequest(CvcMutatedFixtures
                        .rsaRequestWithLeadingZeroes("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, RSA_2048))
                .orElseThrow();

        // when
        ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("same");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ParsedRequest parseRsaRequestFor(KeyPair key) {
        return handler
                .parseRequest(CvcMutatedFixtures.rsaRequest("request-00001.cvreq", SHA256_RSA_KEY_OID, SHA256_RSA, key))
                .orElseThrow();
    }

    private ParsedCertificate parseRsaCertificateOfTheRequestHolder(KeyPair key) {
        String holder = CvcFixtures.request("request-00001.cvreq").body().holderReference();
        return handler
                .parseCertificate(CvcMutatedFixtures
                        .rsaCertificate(holder, "SEXXXRSA00001", CvcMutatedFixtures.DOMESTIC_DV_AUTHORIZATION,
                                SHA256_RSA_KEY_OID, key, SHA256_RSA, key))
                .orElseThrow();
    }
}
