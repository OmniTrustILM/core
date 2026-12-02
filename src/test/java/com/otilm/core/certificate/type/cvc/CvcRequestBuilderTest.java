package com.otilm.core.certificate.type.cvc;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class CvcRequestBuilderTest {

    private static final String HOLDER = "SEILMTERM00005";
    private static final String AUTHORITY = "SEILMDV00001";
    private static final String ECDSA_SHA_224 = "0.4.0.127.0.7.2.2.2.2.2";
    private static final String ECDSA_SHA_256 = "0.4.0.127.0.7.2.2.2.2.3";
    private static final String ECDSA_SHA_384 = "0.4.0.127.0.7.2.2.2.2.4";
    private static final String ECDSA_SHA_512 = "0.4.0.127.0.7.2.2.2.2.5";

    @BeforeAll
    static void registerBouncyCastle() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @ParameterizedTest
    @MethodSource("curvesWithTheirHash")
    void buildsVerifiableRequest_whenKeyIsOnSupportedCurve(String curve, String hash, String algorithmOid,
            String signatureAlgorithm) throws Exception {
        // given
        KeyPair keyPair = generate(curve);
        CvcPublicKey key = CvcRequestBuilder.keyOf(keyPair.getPublic().getEncoded(), hash);
        byte[] body = CvcRequestBuilder.body(key, HOLDER, AUTHORITY);
        byte[] signature = sign(signatureAlgorithm, keyPair, body);

        // when
        CvcRequest parsed = CvcCodec.parseRequest(CvcRequestBuilder.request(body, signature));

        // then
        assertThat(parsed.body().holderReference()).isEqualTo(HOLDER);
        assertThat(parsed.body().authorityReference()).isEqualTo(AUTHORITY);
        assertThat(parsed.body().publicKey().oid()).isEqualTo(algorithmOid);
        assertThat(CvcCrypto.verifyInner(parsed)).isTrue();
    }

    @Test
    void namesTheOidOfTheGivenHash_whenItDiffersFromTheUsualOneOfTheCurve() throws Exception {
        // given
        KeyPair keyPair = generate("secp256r1");
        var hashOfTheCaller = "SHA-512";

        // when
        CvcPublicKey key = CvcRequestBuilder.keyOf(keyPair.getPublic().getEncoded(), hashOfTheCaller);

        // then
        assertThat(key.oid()).isEqualTo(ECDSA_SHA_512);
    }

    @Test
    void refusesRsaKey_whenBuildingTheKeyObject() throws Exception {
        // given
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        byte[] rsaKey = generator.generateKeyPair().getPublic().getEncoded();

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(rsaKey, "SHA-256");

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining("elliptic curve");
    }

    @Test
    void refusesCurveOutsideTheSupportedSet_whenBuildingTheKeyObject() throws Exception {
        // given
        byte[] unsupportedCurveKey = generate("secp256k1").getPublic().getEncoded();

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(unsupportedCurveKey, "SHA-256");

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    void refusesUnknownHash_whenBuildingTheKeyObject() throws Exception {
        // given
        byte[] key = generate("secp256r1").getPublic().getEncoded();
        var hashWithoutCvcOid = "SHA3-256";

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(key, hashWithoutCvcOid);

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining(hashWithoutCvcOid);
    }

    @ParameterizedTest
    @MethodSource("curvesWithSignatureLength")
    void returnsTwiceTheOrderLength_whenAskedForTheSignatureLength(String curve, int expectedLength) throws Exception {
        // given
        CvcPublicKey key = CvcRequestBuilder.keyOf(generate(curve).getPublic().getEncoded(), "SHA-256");

        // when
        int length = CvcRequestBuilder.signatureLength(key);

        // then
        assertThat(length).isEqualTo(expectedLength);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> curvesWithTheirHash() {
        return Stream
                .of(arguments("secp224r1", "SHA-224", ECDSA_SHA_224, "SHA224withPLAIN-ECDSA"),
                        arguments("secp256r1", "SHA-256", ECDSA_SHA_256, "SHA256withPLAIN-ECDSA"),
                        arguments("secp384r1", "SHA-384", ECDSA_SHA_384, "SHA384withPLAIN-ECDSA"),
                        arguments("brainpoolP256r1", "SHA-256", ECDSA_SHA_256, "SHA256withPLAIN-ECDSA"),
                        arguments("brainpoolP512r1", "SHA-512", ECDSA_SHA_512, "SHA512withPLAIN-ECDSA"));
    }

    private static Stream<Arguments> curvesWithSignatureLength() {
        return Stream
                .of(arguments("secp256r1", 64), arguments("secp384r1", 96), arguments("brainpoolP512r1", 128),
                        arguments("secp521r1", 132));
    }

    private static KeyPair generate(String curve) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static byte[] sign(String algorithm, KeyPair keyPair, byte[] data) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(algorithm, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.update(data);
        return signature.sign();
    }
}
