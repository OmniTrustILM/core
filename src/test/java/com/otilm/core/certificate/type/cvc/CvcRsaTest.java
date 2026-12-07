package com.otilm.core.certificate.type.cvc;

import com.otilm.core.util.CvcMutatedFixtures;
import java.security.KeyPair;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.otilm.core.util.CvcFixtures.certificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CvcRsaTest {

    private static final KeyPair RSA_2048 = CvcMutatedFixtures.newRsaKeyPair(2048);

    private static final String ALGORITHMS = """
            0.4.0.127.0.7.2.2.2.1.1,SHA1withRSA
            0.4.0.127.0.7.2.2.2.1.2,SHA256withRSA
            0.4.0.127.0.7.2.2.2.1.5,SHA512withRSA
            0.4.0.127.0.7.2.2.2.1.3,SHA1withRSAandMGF1
            0.4.0.127.0.7.2.2.2.1.4,SHA256withRSAandMGF1
            0.4.0.127.0.7.2.2.2.1.6,SHA512withRSAandMGF1
            """;

    @ParameterizedTest
    @CsvSource(textBlock = ALGORITHMS)
    void verifiesTheSignatureOfACvca_whenItSignsItselfWithAnRsaKey(String keyOid, String algorithm) {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca(keyOid, algorithm, RSA_2048);
        CvcCertificate cvca = CvcCodec.parseCertificate(content);

        // when
        boolean valid = CvcCrypto.verify(cvca, cvca.body().publicKey());

        // then
        assertThat(valid).isTrue();
    }

    @ParameterizedTest
    @CsvSource(textBlock = ALGORITHMS)
    void verifiesTheInnerSignatureOfARequest_whenItIsSignedWithAnRsaKey(String keyOid, String algorithm) {
        // given
        byte[] content = CvcMutatedFixtures.rsaRequest("request-00001.cvreq", keyOid, algorithm, RSA_2048);
        CvcRequest request = CvcCodec.parseRequest(content);

        // when
        boolean valid = CvcCrypto.verifyInner(request);

        // then
        assertThat(valid).isTrue();
    }

    @Test
    void refusesTheSignature_whenAnRsaCvcaWasSignedWithAnotherHashThanItsKeyNames() {
        // given — the key names SHA-256, the signature is made with SHA-512
        String sha256KeyOid = "0.4.0.127.0.7.2.2.2.1.2";
        String sha512Signature = "SHA512withRSA";
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca(sha256KeyOid, sha512Signature, RSA_2048);
        CvcCertificate cvca = CvcCodec.parseCertificate(content);

        // when
        boolean valid = CvcCrypto.verify(cvca, cvca.body().publicKey());

        // then
        assertThat(valid).isFalse();
    }

    @Test
    void refusesTheSignature_whenAnRsaKeyDidNotSignTheCertificate() {
        // given
        String keyOid = "0.4.0.127.0.7.2.2.2.1.2";
        CvcCertificate cvca = CvcCodec
                .parseCertificate(CvcMutatedFixtures.selfSignedRsaCvca(keyOid, "SHA256withRSA", RSA_2048));
        CvcPublicKey anotherKey = CvcCodec
                .parseCertificate(CvcMutatedFixtures
                        .selfSignedRsaCvca(keyOid, "SHA256withRSA", CvcMutatedFixtures.newRsaKeyPair(2048)))
                .body()
                .publicKey();

        // when
        boolean valid = CvcCrypto.verify(cvca, anotherKey);

        // then
        assertThat(valid).isFalse();
    }

    @Test
    void givesTheSizeOfTheModulus_whenAskedForTheSizeOfAnRsaKey() {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca("0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA", RSA_2048);
        CvcPublicKey key = CvcCodec.parseCertificate(content).body().publicKey();

        // when
        int size = CvcCrypto.keySize(key);

        // then
        assertThat(size).isEqualTo(2048);
    }

    @ParameterizedTest
    @CsvSource(textBlock = ALGORITHMS)
    void namesTheSignatureAlgorithmOfTheKey_whenAskedForTheDisplayNameOfAnRsaKey(String keyOid, String expected) {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca(keyOid, expected, RSA_2048);
        CvcPublicKey key = CvcCodec.parseCertificate(content).body().publicKey();

        // when
        String algorithm = CvcCrypto.signatureAlgorithmOf(key);

        // then
        assertThat(algorithm).isEqualTo(expected);
    }

    @Test
    void refusesToNameACurve_whenTheKeyIsAnRsaKey() {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca("0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA", RSA_2048);
        CvcPublicKey key = CvcCodec.parseCertificate(content).body().publicKey();

        // when
        ThrowingCallable naming = () -> CvcCrypto.curveOf(key);

        // then
        assertThatThrownBy(naming).isInstanceOf(CvcFormatException.class).hasMessageContaining("no curve");
    }

    @Test
    void refusesTheCertificate_whenTheModulusIsShorterThanTheMinimum() {
        // given
        KeyPair tooShort = CvcMutatedFixtures.newRsaKeyPair(512);
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca("0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA", tooShort);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("modulus");
    }

    @Test
    void refusesTheKey_whenTheExponentIsEven() {
        // given
        byte[] evenExponent = {4};
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der",
                        CvcMutatedFixtures.rsaKeyObjectWithExponent("0.4.0.127.0.7.2.2.2.1.2", RSA_2048, evenExponent));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("exponent");
    }

    @Test
    void refusesTheKey_whenAnRsaIdentifierIsFollowedByAnEllipticCurvePoint() {
        // given
        byte[] pointInPlaceOfModulus = CvcMutatedFixtures
                .certificateWithKey("terminal-00001.cvc-der",
                        CvcMutatedFixtures.keyWithOid("terminal-00001.cvc-der", "0.4.0.127.0.7.2.2.2.1.2"));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(pointInPlaceOfModulus);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("RSA public key");
    }

    @Test
    void tellsAnRsaKeyFromAnEllipticCurveKey_whenComparingKeys() {
        // given
        CvcPublicKey ec = certificate("terminal-00001.cvc-der").body().publicKey();
        byte[] rsaContent = CvcMutatedFixtures.selfSignedRsaCvca("0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA", RSA_2048);
        CvcPublicKey rsa = CvcCodec.parseCertificate(rsaContent).body().publicKey();
        CvcPublicKey sameRsa = CvcCodec.parseCertificate(rsaContent).body().publicKey();

        // when
        boolean ecIsRsa = ec.sameKeyAs(rsa);
        boolean rsaIsItself = rsa.sameKeyAs(sameRsa);

        // then
        assertThat(ecIsRsa).isFalse();
        assertThat(rsaIsItself).isTrue();
    }

    @Test
    void takesTheKeysAsOne_whenOneEncodingOfTheModulusHasALeadingZeroByte() {
        // given
        CvcPublicKey key = CvcPublicKey
                .rsa("0.4.0.127.0.7.2.2.2.1.2", new byte[]{(byte) 0xc5, 0x31, 0x07}, new byte[]{0x01, 0x00, 0x01});
        CvcPublicKey withLeadingZeroes = CvcPublicKey
                .rsa("0.4.0.127.0.7.2.2.2.1.2", new byte[]{0x00, (byte) 0xc5, 0x31, 0x07},
                        new byte[]{0x00, 0x01, 0x00, 0x01});

        // when
        boolean sameKey = key.sameKeyAs(withLeadingZeroes);

        // then
        assertThat(sameKey).isTrue();
        assertThat(key).isEqualTo(withLeadingZeroes).hasSameHashCodeAs(withLeadingZeroes);
    }

    @Test
    void takesTheKeysAsTwo_whenTheModuliDifferInAByte() {
        // given
        CvcPublicKey key = CvcPublicKey
                .rsa("0.4.0.127.0.7.2.2.2.1.2", new byte[]{(byte) 0xc5, 0x31, 0x07}, new byte[]{0x01, 0x00, 0x01});
        CvcPublicKey other = CvcPublicKey
                .rsa("0.4.0.127.0.7.2.2.2.1.2", new byte[]{(byte) 0xc5, 0x31, 0x09}, new byte[]{0x01, 0x00, 0x01});

        // when
        boolean sameKey = key.sameKeyAs(other);

        // then
        assertThat(sameKey).isFalse();
    }

    @Test
    void sharesTheDomain_onlyBetweenKeysOfOneKind() {
        // given
        CvcPublicKey ec = certificate("terminal-00001.cvc-der").body().publicKey();
        CvcPublicKey rsa = CvcCodec
                .parseCertificate(
                        CvcMutatedFixtures.selfSignedRsaCvca("0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA", RSA_2048))
                .body()
                .publicKey();

        // when / then
        assertThat(CvcCrypto.usesSameDomain(rsa, rsa)).isTrue();
        assertThat(CvcCrypto.usesSameDomain(ec, rsa)).isFalse();
        assertThat(CvcCrypto.usesSameDomain(rsa, ec)).isFalse();
        assertThat(CvcCrypto.usesSameDomain(ec, ec)).isTrue();
    }
}
