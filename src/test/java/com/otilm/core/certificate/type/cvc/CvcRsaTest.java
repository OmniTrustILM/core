package com.otilm.core.certificate.type.cvc;

import com.otilm.core.util.CvcMutatedFixtures;
import java.math.BigInteger;
import java.security.KeyPair;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import static com.otilm.core.util.CvcFixtures.certificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class CvcRsaTest {

    private static final KeyPair RSA_2048 = CvcMutatedFixtures.newRsaKeyPair(2048);

    private static final String ALGORITHMS = """
            0.4.0.127.0.7.2.2.2.1.2,SHA256withRSA
            0.4.0.127.0.7.2.2.2.1.5,SHA512withRSA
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
    void refusesTheSignature_whenTheKeyIsTooShortForTheSaltOfItsPssHash() {
        // given — a 1024-bit key naming PSS with SHA-512, whose 64-byte hash and 64-byte salt do not fit
        String pssSha512KeyOid = "0.4.0.127.0.7.2.2.2.1.6";
        KeyPair shortKey = CvcMutatedFixtures.newRsaKeyPair(1024);
        CvcCertificate cvca = CvcCodec
                .parseCertificate(CvcMutatedFixtures.selfSignedRsaCvca(pssSha512KeyOid, "SHA256withRSA", shortKey));

        // when
        boolean valid = CvcCrypto.verify(cvca, cvca.body().publicKey());

        // then
        assertThat(valid).isFalse();
    }

    @ParameterizedTest
    @CsvSource({"0.4.0.127.0.7.2.2.2.1.1", "0.4.0.127.0.7.2.2.2.1.3"})
    void refusesTheKey_whenItNamesAnRsaSignatureWithSha1(String sha1KeyOid) {
        // given
        byte[] content = CvcMutatedFixtures.selfSignedRsaCvca(sha1KeyOid, "SHA1withRSA", RSA_2048);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("not supported");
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
    void doesNotTakeAnEllipticCurveKeyForAnRsaKey_whenComparingKeys() {
        // given
        CvcPublicKey ec = certificate("terminal-00001.cvc-der").body().publicKey();
        CvcPublicKey rsa = parseRsaKey();

        // when
        boolean sameKey = ec.sameKeyAs(rsa);

        // then
        assertThat(sameKey).isFalse();
    }

    @Test
    void takesTwoCopiesOfAnRsaKeyForOne_whenComparingKeys() {
        // given
        CvcPublicKey rsa = parseRsaKey();
        CvcPublicKey copy = parseRsaKey();

        // when
        boolean sameKey = rsa.sameKeyAs(copy);

        // then
        assertThat(sameKey).isTrue();
    }

    @Test
    void takesTheKeysAsOne_whenOneEncodingOfTheModulusAndTheExponentHasLeadingZeroBytes() {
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
    void takesTheKeysAsTwo_whenTheModuliAreTheSameAndTheExponentsDiffer() {
        // given
        byte[] modulus = {(byte) 0xc5, 0x31, 0x07};
        CvcPublicKey key = CvcPublicKey.rsa("0.4.0.127.0.7.2.2.2.1.2", modulus, new byte[]{0x01, 0x00, 0x01});
        CvcPublicKey other = CvcPublicKey.rsa("0.4.0.127.0.7.2.2.2.1.2", modulus, new byte[]{0x03});

        // when
        boolean sameKey = key.sameKeyAs(other);

        // then
        assertThat(sameKey).isFalse();
        assertThat(key).isNotEqualTo(other);
    }

    @Test
    void refusesToBuildTheKey_whenTheModulusHasASmallFactorThatTheProviderRejects() {
        // given — 2^2047 + 1 is odd, 2048 bits long and divisible by 3
        BigInteger modulus = buildOddModulusOfBits(2048);
        CvcPublicKey key = CvcPublicKey
                .rsa("0.4.0.127.0.7.2.2.2.1.2", modulus.toByteArray(), BigInteger.valueOf(65537).toByteArray());

        // when
        ThrowingCallable building = () -> CvcCrypto.publicKeyOf(key);

        // then
        assertThatThrownBy(building).isInstanceOf(CvcFormatException.class);
    }

    @ParameterizedTest
    @CsvSource({"rsa,rsa,true", "ec,ec,true", "ec,rsa,false", "rsa,ec,false"})
    void reportsWhetherTheKeysShareADomain_whenTheyAreOfTheGivenKinds(String firstKind, String secondKind,
            boolean expected) {
        // given
        CvcPublicKey first = readKeyOfKind(firstKind);
        CvcPublicKey second = readKeyOfKind(secondKind);

        // when
        boolean sameDomain = CvcCrypto.usesSameDomain(first, second);

        // then
        assertThat(sameDomain).isEqualTo(expected);
    }

    @ParameterizedTest
    @MethodSource("unusableRsaKeys")
    void refusesTheKey_whenTheModulusOrTheExponentIsOutsideTheLimits(BigInteger modulus, BigInteger exponent) {
        // given — a modulus or an exponent the platform refuses

        // when
        ThrowingCallable requiring = () -> CvcCrypto.requireUsableRsaKey(modulus, exponent);

        // then
        assertThatThrownBy(requiring).isInstanceOf(CvcFormatException.class);
    }

    @ParameterizedTest
    @MethodSource("usableRsaKeys")
    void acceptsTheKey_whenTheModulusAndTheExponentAreAtTheLimits(BigInteger modulus, BigInteger exponent) {
        // given — a modulus and an exponent on the edge of what the platform accepts
        CvcPublicKey key = CvcPublicKey.rsa("0.4.0.127.0.7.2.2.2.1.2", modulus.toByteArray(), exponent.toByteArray());

        // when
        Throwable thrown = catchThrowable(() -> {
            CvcCrypto.requireUsableRsaKey(modulus, exponent);
            CvcCrypto.publicKeyOf(key);
        });

        // then
        assertThat(thrown).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> unusableRsaKeys() {
        BigInteger exponent = BigInteger.valueOf(65537);
        BigInteger modulus = buildOddModulusOfBits(2048);
        return Stream
                .of(arguments(named("modulus one bit short of 1024", buildOddModulusOfBits(1023)), exponent),
                        arguments(named("modulus one bit over 8192", buildOddModulusOfBits(8193)), exponent),
                        arguments(named("even modulus", BigInteger.ONE.shiftLeft(2047)), exponent),
                        arguments(named("exponent 1", modulus), BigInteger.ONE),
                        arguments(named("even exponent", modulus), BigInteger.valueOf(65536)),
                        arguments(named("exponent of 33 bits", modulus),
                                BigInteger.ONE.shiftLeft(32).add(BigInteger.ONE)),
                        arguments(named("exponent equal to the modulus", modulus), modulus),
                        arguments(named("exponent above the modulus", modulus), modulus.add(BigInteger.TWO)));
    }

    private static Stream<Arguments> usableRsaKeys() {
        return Stream
                .of(arguments(named("1024-bit modulus", buildModulusWithoutSmallFactor(1024)),
                        BigInteger.valueOf(65537)),
                        arguments(named("8192-bit modulus", buildModulusWithoutSmallFactor(8192)),
                                BigInteger.valueOf(65537)),
                        arguments(named("exponent 3", buildModulusWithoutSmallFactor(2048)), BigInteger.valueOf(3)));
    }

    /** The least odd number of the given length above 2^(bits-1) that no prime below 1000 divides. */
    private static BigInteger buildModulusWithoutSmallFactor(int bits) {
        BigInteger smallPrimes = BigInteger.ONE;
        for (int prime = 2; prime < 1000; prime++) {
            if (BigInteger.valueOf(prime).isProbablePrime(20)) {
                smallPrimes = smallPrimes.multiply(BigInteger.valueOf(prime));
            }
        }
        BigInteger candidate = buildOddModulusOfBits(bits);
        while (!candidate.gcd(smallPrimes).equals(BigInteger.ONE)) {
            candidate = candidate.add(BigInteger.TWO);
        }
        return candidate;
    }

    /** An odd number of the given length, 2^(bits-1) + 1, which has the factor 3 when bits is even. */
    private static BigInteger buildOddModulusOfBits(int bits) {
        return BigInteger.ONE.shiftLeft(bits - 1).add(BigInteger.ONE);
    }

    private static CvcPublicKey parseRsaKey() {
        return CvcCodec
                .parseCertificate(
                        CvcMutatedFixtures.selfSignedRsaCvca("0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA", RSA_2048))
                .body()
                .publicKey();
    }

    private static CvcPublicKey readKeyOfKind(String kind) {
        return "rsa".equals(kind) ? parseRsaKey() : certificate("terminal-00001.cvc-der").body().publicKey();
    }
}
