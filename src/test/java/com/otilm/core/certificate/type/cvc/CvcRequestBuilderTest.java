package com.otilm.core.certificate.type.cvc;

import com.otilm.core.util.CvcMutatedFixtures;
import com.otilm.core.util.PkiFixtures;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.Security;
import java.security.Signature;
import java.util.Arrays;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class CvcRequestBuilderTest {

    private static final int TAG_PUBLIC_KEY = 0x7F49;
    private static final int TAG_SECOND_COEFFICIENT = 0x83;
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
        KeyPair keyPair = PkiFixtures.keyPair(curve);
        CvcPublicKey key = CvcRequestBuilder.keyOf(keyPair.getPublic().getEncoded(), buildEcdsaAlgorithm(hash));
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
    void keepsReferencesWithLatinOneCharacters_whenBuildingTheBody() throws Exception {
        // given
        KeyPair keyPair = PkiFixtures.keyPair("secp256r1");
        CvcPublicKey key = CvcRequestBuilder.keyOf(keyPair.getPublic().getEncoded(), buildEcdsaAlgorithm("SHA-256"));
        var holderWithUmlaut = "DEBÜRO00001";
        var authorityWithUmlaut = "DEBÜCA00001";
        byte[] body = CvcRequestBuilder.body(key, holderWithUmlaut, authorityWithUmlaut);
        byte[] signature = sign("SHA256withPLAIN-ECDSA", keyPair, body);

        // when
        CvcRequest parsed = CvcCodec.parseRequest(CvcRequestBuilder.request(body, signature));

        // then
        assertThat(parsed.body().holderReference()).isEqualTo(holderWithUmlaut);
        assertThat(parsed.body().authorityReference()).isEqualTo(authorityWithUmlaut);
    }

    @Test
    void namesTheOidOfTheGivenHash_whenItDiffersFromTheUsualOneOfTheCurve() {
        // given
        KeyPair keyPair = PkiFixtures.keyPair("secp256r1");
        var hashOfTheCaller = "SHA-512";

        // when
        CvcPublicKey key = CvcRequestBuilder
                .keyOf(keyPair.getPublic().getEncoded(), buildEcdsaAlgorithm(hashOfTheCaller));

        // then
        assertThat(key.oid()).isEqualTo(ECDSA_SHA_512);
    }

    @Test
    void refusesRsaKey_whenTheAlgorithmIsEcdsa() {
        // given
        byte[] rsaKey = CvcMutatedFixtures.newRsaKeyPair(2048).getPublic().getEncoded();

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(rsaKey, buildEcdsaAlgorithm("SHA-256"));

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining("elliptic curve");
    }

    @Test
    void encodesTheCurveCoefficientsAtTheirMinimumWidth_whenTheFieldIsWiderThanTheCoefficient() {
        // given
        KeyPair keyPair = PkiFixtures.keyPair("secp521r1");
        CvcPublicKey key = CvcRequestBuilder.keyOf(keyPair.getPublic().getEncoded(), buildEcdsaAlgorithm("SHA-512"));
        BigInteger secondCoefficient = key.parameters().getCurve().getB().toBigInteger();

        // when
        byte[] body = CvcRequestBuilder.body(key, HOLDER, AUTHORITY);

        // then
        byte[] encodedCoefficient = readField(body, TAG_SECOND_COEFFICIENT);
        assertThat(encodedCoefficient).hasSize((secondCoefficient.bitLength() + 7) / 8);
        assertThat(new BigInteger(1, encodedCoefficient)).isEqualTo(secondCoefficient);
    }

    @Test
    void refusesEcKeyWithoutDomainParameters_whenBuildingTheBody() {
        // given
        KeyPair keyPair = PkiFixtures.keyPair("secp256r1");
        CvcPublicKey withParameters = CvcRequestBuilder
                .keyOf(keyPair.getPublic().getEncoded(), buildEcdsaAlgorithm("SHA-256"));
        CvcPublicKey pointOnly = new CvcPublicKey(withParameters.oid(), withParameters.point(), null);

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.body(pointOnly, HOLDER, AUTHORITY);

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining("domain parameters");
    }

    @Test
    void namesNoParserDetail_whenTheStoredPublicKeyCannotBeRead() {
        // given
        byte[] unreadableKey = {1, 2, 3};

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(unreadableKey, buildEcdsaAlgorithm("SHA-256"));

        // then
        assertThatThrownBy(build)
                .isInstanceOf(CvcFormatException.class)
                .hasMessageContaining("The stored public key cannot be read");
    }

    @Test
    void refusesCurveOutsideTheSupportedSet_whenBuildingTheKeyObject() {
        // given
        byte[] unsupportedCurveKey = PkiFixtures.keyPair("secp256k1").getPublic().getEncoded();

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(unsupportedCurveKey, buildEcdsaAlgorithm("SHA-256"));

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    void refusesUnknownHash_whenBuildingTheKeyObject() {
        // given
        byte[] key = PkiFixtures.keyPair("secp256r1").getPublic().getEncoded();
        var hashWithoutCvcOid = "SHA3-256";

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(key, buildEcdsaAlgorithm(hashWithoutCvcOid));

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining(hashWithoutCvcOid);
    }

    @ParameterizedTest
    @MethodSource("curvesWithSignatureLength")
    void returnsTwiceTheOrderLength_whenAskedForTheSignatureLength(String curve, int expectedLength) {
        // given
        CvcPublicKey key = CvcRequestBuilder
                .keyOf(PkiFixtures.keyPair(curve).getPublic().getEncoded(), buildEcdsaAlgorithm("SHA-256"));

        // when
        int length = CvcRequestBuilder.signatureLength(key);

        // then
        assertThat(length).isEqualTo(expectedLength);
    }

    @ParameterizedTest
    @MethodSource("ecdsaAlgorithmsWithTheirHash")
    void namesTheHash_whenTheSignerUsesEcdsaWithAShaTwoHash(AlgorithmIdentifier algorithm, String expectedHash) {
        // given — an algorithm identifier of the kind a token signer reports

        // when
        CvcSignatureAlgorithm named = CvcRequestBuilder.algorithmOf(algorithm);

        // then
        assertThat(named).isEqualTo(buildEcdsaAlgorithm(expectedHash));
    }

    @ParameterizedTest
    @MethodSource("algorithmsCvcCannotCarry")
    void refusesTheAlgorithm_whenItIsNeitherEcdsaNorRsaWithAShaTwoHash(AlgorithmIdentifier algorithm) {
        // given — an algorithm the signature attributes of the key can select

        // when
        ThrowingCallable name = () -> CvcRequestBuilder.algorithmOf(algorithm);

        // then
        assertThatThrownBy(name).isInstanceOf(CvcFormatException.class).hasMessageContaining("ECDSA");
    }

    @Test
    void padsRAndSOnTheLeft_whenTheSignerStrippedTheirLeadingZeros() throws Exception {
        // given
        CvcPublicKey key = CvcRequestBuilder
                .keyOf(PkiFixtures.keyPair("secp256r1").getPublic().getEncoded(), buildEcdsaAlgorithm("SHA-256"));
        var shortR = BigInteger.valueOf(0x1234);
        var fullS = BigInteger.ONE.shiftLeft(255).add(BigInteger.TEN);
        byte[] der = new DERSequence(new ASN1Integer[]{new ASN1Integer(shortR), new ASN1Integer(fullS)}).getEncoded();

        // when
        byte[] plain = CvcRequestBuilder.plainSignature(der, key);

        // then
        assertThat(plain).hasSize(64);
        assertThat(new BigInteger(1, Arrays.copyOfRange(plain, 0, 32))).isEqualTo(shortR);
        assertThat(new BigInteger(1, Arrays.copyOfRange(plain, 32, 64))).isEqualTo(fullS);
    }

    @Test
    void refusesTheSignature_whenItIsNotDer() {
        // given
        CvcPublicKey key = CvcRequestBuilder
                .keyOf(PkiFixtures.keyPair("secp256r1").getPublic().getEncoded(), buildEcdsaAlgorithm("SHA-256"));
        var notDer = new byte[]{1, 2, 3};

        // when
        ThrowingCallable convert = () -> CvcRequestBuilder.plainSignature(notDer, key);

        // then
        assertThatThrownBy(convert).isInstanceOf(CvcFormatException.class);
    }

    @ParameterizedTest
    @MethodSource("rsaAlgorithms")
    void buildsVerifiableRequest_whenKeyIsRsa(CvcSignatureAlgorithm algorithm, String algorithmOid,
            String signatureAlgorithm) throws Exception {
        // given
        KeyPair keyPair = CvcMutatedFixtures.newRsaKeyPair(2048);
        CvcPublicKey key = CvcRequestBuilder.keyOf(keyPair.getPublic().getEncoded(), algorithm);
        byte[] body = CvcRequestBuilder.body(key, HOLDER, AUTHORITY);
        byte[] signature = CvcRequestBuilder.plainSignature(sign(signatureAlgorithm, keyPair, body), key);

        // when
        CvcRequest parsed = CvcCodec.parseRequest(CvcRequestBuilder.request(body, signature));

        // then
        assertThat(parsed.body().publicKey().oid()).isEqualTo(algorithmOid);
        assertThat(parsed.body().publicKey().isRsa()).isTrue();
        assertThat(CvcCrypto.verifyInner(parsed)).isTrue();
    }

    @Test
    void refusesEcKey_whenTheAlgorithmIsRsa() {
        // given
        byte[] ecKey = PkiFixtures.keyPair("secp256r1").getPublic().getEncoded();
        var rsa = new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5);

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(ecKey, rsa);

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining("not an RSA key");
    }

    @Test
    void refusesHashWithoutRsaAlgorithm_whenBuildingTheRsaKeyObject() {
        // given
        byte[] rsaKey = CvcMutatedFixtures.newRsaKeyPair(2048).getPublic().getEncoded();
        var hashWithoutRsaAlgorithm = "SHA-384";
        var rsaWithThatHash = new CvcSignatureAlgorithm(hashWithoutRsaAlgorithm,
                CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5);

        // when
        ThrowingCallable build = () -> CvcRequestBuilder.keyOf(rsaKey, rsaWithThatHash);

        // then
        assertThatThrownBy(build).isInstanceOf(CvcFormatException.class).hasMessageContaining(hashWithoutRsaAlgorithm);
    }

    @Test
    void returnsTheModulusLength_whenAskedForTheSignatureLengthOfAnRsaKey() {
        // given
        CvcPublicKey key = CvcRequestBuilder
                .keyOf(CvcMutatedFixtures.newRsaKeyPair(2048).getPublic().getEncoded(),
                        new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5));

        // when
        int length = CvcRequestBuilder.signatureLength(key);

        // then
        assertThat(length).isEqualTo(256);
    }

    @Test
    void refusesTheSignature_whenItIsNotAsLongAsTheModulus() {
        // given
        CvcPublicKey key = CvcRequestBuilder
                .keyOf(CvcMutatedFixtures.newRsaKeyPair(2048).getPublic().getEncoded(),
                        new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5));
        var shortSignature = new byte[100];

        // when
        ThrowingCallable convert = () -> CvcRequestBuilder.plainSignature(shortSignature, key);

        // then
        assertThatThrownBy(convert).isInstanceOf(CvcFormatException.class).hasMessageContaining("modulus");
    }

    @ParameterizedTest
    @MethodSource("rsaSignerAlgorithms")
    void namesTheAlgorithm_whenTheSignerUsesRsa(AlgorithmIdentifier algorithm, CvcSignatureAlgorithm expected) {
        // given — an algorithm identifier of the kind a token signer reports

        // when
        CvcSignatureAlgorithm named = CvcRequestBuilder.algorithmOf(algorithm);

        // then
        assertThat(named).isEqualTo(expected);
    }

    @ParameterizedTest
    @MethodSource("pssAlgorithmsCvcCannotCarry")
    void refusesTheAlgorithm_whenItsPssParametersAreNotThoseOfCvc(AlgorithmIdentifier algorithm) {
        // given — an RSA-PSS algorithm the signature attributes of the key can select

        // when
        ThrowingCallable name = () -> CvcRequestBuilder.algorithmOf(algorithm);

        // then
        assertThatThrownBy(name).isInstanceOf(CvcFormatException.class).hasMessageContaining("RSA-PSS");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static byte[] readField(byte[] body, int fieldTag) {
        byte[] bodyContent = BerTlv.readAll(body).getFirst().value();
        BerTlv publicKey = BerTlv
                .readAll(bodyContent)
                .stream()
                .filter(tlv -> tlv.tag() == TAG_PUBLIC_KEY)
                .findFirst()
                .orElseThrow();
        return BerTlv
                .readAll(publicKey.value())
                .stream()
                .filter(tlv -> tlv.tag() == fieldTag)
                .findFirst()
                .orElseThrow()
                .value();
    }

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

    private static Stream<Arguments> ecdsaAlgorithmsWithTheirHash() {
        return Stream
                .of(arguments(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA224), "SHA-224"),
                        arguments(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256), "SHA-256"),
                        arguments(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384), "SHA-384"),
                        arguments(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA512), "SHA-512"));
    }

    private static Stream<Arguments> algorithmsCvcCannotCarry() {
        return Stream
                .of(cannotCarry("RSA PKCS#1 with SHA-1", PKCSObjectIdentifiers.sha1WithRSAEncryption),
                        cannotCarry("ECDSA with SHA-1", X9ObjectIdentifiers.ecdsa_with_SHA1),
                        cannotCarry("ECDSA with SHA3-256", NISTObjectIdentifiers.id_ecdsa_with_sha3_256));
    }

    private static Arguments cannotCarry(String description, ASN1ObjectIdentifier algorithm) {
        return arguments(named(description, new AlgorithmIdentifier(algorithm)));
    }

    private static CvcSignatureAlgorithm buildEcdsaAlgorithm(String hash) {
        return new CvcSignatureAlgorithm(hash, CvcSignatureAlgorithm.Scheme.ECDSA);
    }

    private static Stream<Arguments> rsaAlgorithms() {
        return Stream
                .of(arguments(new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5),
                        "0.4.0.127.0.7.2.2.2.1.2", "SHA256withRSA"),
                        arguments(new CvcSignatureAlgorithm("SHA-512", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5),
                                "0.4.0.127.0.7.2.2.2.1.5", "SHA512withRSA"),
                        arguments(new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PSS),
                                "0.4.0.127.0.7.2.2.2.1.4", "SHA256withRSAandMGF1"),
                        arguments(new CvcSignatureAlgorithm("SHA-512", CvcSignatureAlgorithm.Scheme.RSA_PSS),
                                "0.4.0.127.0.7.2.2.2.1.6", "SHA512withRSAandMGF1"));
    }

    private static Stream<Arguments> rsaSignerAlgorithms() {
        return Stream
                .of(arguments(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption),
                        new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5)),
                        arguments(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha512WithRSAEncryption),
                                new CvcSignatureAlgorithm("SHA-512", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5)),
                        arguments(buildPssAlgorithm(NISTObjectIdentifiers.id_sha256, 32),
                                new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PSS)),
                        arguments(buildPssAlgorithm(NISTObjectIdentifiers.id_sha512, 64),
                                new CvcSignatureAlgorithm("SHA-512", CvcSignatureAlgorithm.Scheme.RSA_PSS)));
    }

    private static Stream<Arguments> pssAlgorithmsCvcCannotCarry() {
        return Stream
                .of(arguments(
                        named("without parameters", new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS))),
                        arguments(named("SHA-1", buildPssAlgorithm(OIWObjectIdentifiers.idSHA1, 20))),
                        arguments(named("SHA-384", buildPssAlgorithm(NISTObjectIdentifiers.id_sha384, 48))),
                        arguments(named("salt shorter than the hash",
                                buildPssAlgorithm(NISTObjectIdentifiers.id_sha256, 20))),
                        arguments(named("MGF1 over another hash than the signature",
                                buildPssAlgorithm(NISTObjectIdentifiers.id_sha256, NISTObjectIdentifiers.id_sha512,
                                        32))),
                        arguments(named("a mask other than MGF1",
                                buildPssWithMask(PKCSObjectIdentifiers.rsaEncryption))));
    }

    private static AlgorithmIdentifier buildPssAlgorithm(ASN1ObjectIdentifier hash, int saltLength) {
        return buildPssAlgorithm(hash, hash, saltLength);
    }

    private static AlgorithmIdentifier buildPssAlgorithm(ASN1ObjectIdentifier hash, ASN1ObjectIdentifier maskHash,
            int saltLength) {
        AlgorithmIdentifier hashAlgorithm = new AlgorithmIdentifier(hash, DERNull.INSTANCE);
        AlgorithmIdentifier maskHashAlgorithm = new AlgorithmIdentifier(maskHash, DERNull.INSTANCE);
        return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS,
                new RSASSAPSSparams(hashAlgorithm,
                        new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, maskHashAlgorithm),
                        new ASN1Integer(saltLength), new ASN1Integer(1)));
    }

    private static AlgorithmIdentifier buildPssWithMask(ASN1ObjectIdentifier maskAlgorithm) {
        AlgorithmIdentifier hashAlgorithm = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);
        return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, new RSASSAPSSparams(hashAlgorithm,
                new AlgorithmIdentifier(maskAlgorithm, hashAlgorithm), new ASN1Integer(32), new ASN1Integer(1)));
    }

    private static byte[] sign(String algorithm, KeyPair keyPair, byte[] data) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(algorithm, "BC");
        signature.initSign(keyPair.getPrivate());
        signature.update(data);
        return signature.sign();
    }
}
