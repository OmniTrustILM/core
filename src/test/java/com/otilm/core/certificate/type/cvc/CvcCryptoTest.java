package com.otilm.core.certificate.type.cvc;

import com.otilm.core.util.CvcMutatedFixtures;
import java.util.Arrays;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.otilm.core.util.CvcFixtures.certificate;
import static com.otilm.core.util.CvcFixtures.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CvcCryptoTest {

    @Test
    void namesTheCurveFromTheExplicitParameters_whenTheKeyCarriesThem() {
        // given
        CvcPublicKey key = certificate("cvca.cvc-der").body().publicKey();

        // when
        String curve = CvcCrypto.curveOf(key);

        // then
        assertThat(curve).isEqualTo("secp256r1");
    }

    @ParameterizedTest
    @CsvSource({"terminal-00001.cvc-der,secp256r1", "terminal-p384-00005.cvc-der,secp384r1"})
    void infersTheCurveFromThePoint_whenTheKeyCarriesNoParameters(String sample, String expectedCurve) {
        // given
        CvcPublicKey key = certificate(sample).body().publicKey();

        // when
        String curve = CvcCrypto.curveOf(key);

        // then
        assertThat(curve).isEqualTo(expectedCurve);
    }

    @ParameterizedTest
    @CsvSource({"terminal-00001.cvc-der,256", "terminal-p384-00005.cvc-der,384", "cvca.cvc-der,256"})
    void givesTheSizeOfTheField_whenAskedForTheKeySize(String sample, int expectedSize) {
        // given
        CvcPublicKey key = certificate(sample).body().publicKey();

        // when
        int size = CvcCrypto.keySize(key);

        // then
        assertThat(size).isEqualTo(expectedSize);
    }

    @Test
    void refusesTheKey_whenItsPointIsOnNoCurve() {
        // given
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der", CvcMutatedFixtures.keyWithPointOffTheCurve("cvca.cvc-der"));
        CvcPublicKey key = CvcCodec.parseCertificate(content).body().publicKey();

        // when
        ThrowingCallable building = () -> CvcCrypto.publicKeyOf(key);

        // then
        assertThatThrownBy(building).isInstanceOf(CvcFormatException.class).hasMessageContaining("cannot be used");
    }

    @ParameterizedTest
    @CsvSource({"cvca.cvc-der,cvca.cvc-der", "dv.cvc-der,cvca.cvc-der", "terminal-00001.cvc-der,dv.cvc-der"})
    void verifiesTheSignature_whenTheCertificateIsCheckedWithTheKeyOfItsIssuer(String sample, String issuerSample) {
        // given
        CvcCertificate subject = certificate(sample);
        CvcPublicKey issuerKey = certificate(issuerSample).body().publicKey();

        // when
        boolean valid = CvcCrypto.verify(subject, issuerKey);

        // then
        assertThat(valid).isTrue();
    }

    @Test
    void refusesTheSignature_whenTheCertificateIsCheckedWithAnotherKey() {
        // given
        CvcCertificate cvca = certificate("cvca.cvc-der");
        CvcCertificate terminal = certificate("terminal-00001.cvc-der");

        // when
        boolean terminalByCvca = CvcCrypto.verify(terminal, cvca.body().publicKey());

        // then
        assertThat(terminalByCvca).isFalse();
    }

    @ParameterizedTest
    @CsvSource({"request-00001.cvreq", "request-p384-00005.cvreq"})
    void verifiesTheInnerSignature_whenTheRequestIsSelfSigned(String sample) {
        // given
        CvcRequest request = request(sample);

        // when
        boolean valid = CvcCrypto.verifyInner(request);

        // then
        assertThat(valid).isTrue();
    }

    @Test
    void verifiesTheOuterSignature_whenItWasMadeWithThePreviousKey() {
        // given
        CvcRequest request = request("request-authenticated-00004.cvreq");
        CvcPublicKey previousKey = certificate("terminal-00002.cvc-der").body().publicKey();

        // when
        boolean outerValid = CvcCrypto.verifyOuter(request, previousKey);

        // then
        assertThat(outerValid).isTrue();
    }

    @Test
    void refusesTheOuterSignature_whenAnotherKeyIsGiven() {
        // given
        CvcRequest request = request("request-authenticated-00004.cvreq");
        CvcPublicKey anotherKey = certificate("terminal-00001.cvc-der").body().publicKey();

        // when
        boolean outerValid = CvcCrypto.verifyOuter(request, anotherKey);

        // then
        assertThat(outerValid).isFalse();
    }

    @Test
    void refusesTheOuterSignature_whenTheRequestHasNone() {
        // given
        CvcRequest plain = request("request-00001.cvreq");
        CvcPublicKey key = certificate("terminal-00002.cvc-der").body().publicKey();

        // when
        boolean outerValid = CvcCrypto.verifyOuter(plain, key);

        // then
        assertThat(outerValid).isFalse();
    }

    @Test
    void namesTheCurve_whenTheCofactorOfTheParametersIsOmitted() {
        // given
        byte[] key = CvcMutatedFixtures.keyWithoutField("cvca.cvc-der", 0x87);
        CvcPublicKey withoutCofactor = CvcCodec
                .parseCertificate(CvcMutatedFixtures.certificateWithKey("cvca.cvc-der", key))
                .body()
                .publicKey();

        // when
        String curve = CvcCrypto.curveOf(withoutCofactor);

        // then
        assertThat(curve).isEqualTo("secp256r1");
    }

    @Test
    void refusesTheKey_whenItsExplicitParametersAreThoseOfNoSupportedCurve() {
        // given — the point is on a supported curve, but the order is not the one of any
        byte[] order = certificate("cvca.cvc-der").body().publicKey().parameters().getN().toByteArray();
        order[order.length - 1] ^= 0x01;
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der", CvcMutatedFixtures.keyWithFieldValue("cvca.cvc-der", 0x85, order));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    @Timeout(5)
    void refusesTheKeyWithoutBuildingTheCurve_whenTheOrderIsHuge() {
        // given
        byte[] huge = new byte[4096];
        Arrays.fill(huge, (byte) 0xFF);
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der", CvcMutatedFixtures.keyWithFieldValue("cvca.cvc-der", 0x85, huge));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    void refusesTheKey_whenItsBasePointIsEmpty() {
        // given
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der",
                        CvcMutatedFixtures.keyWithFieldValue("cvca.cvc-der", 0x84, new byte[0]));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    void refusesTheKey_whenItsBasePointIsCompressed() {
        // given
        byte[] generator = certificate("cvca.cvc-der").body().publicKey().parameters().getG().getEncoded(true);
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der",
                        CvcMutatedFixtures.keyWithFieldValue("cvca.cvc-der", 0x84, generator));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    void refusesTheKey_whenItsExplicitParametersCarryAnotherCofactorThanTheStandardCurve() {
        // given
        byte[] content = CvcMutatedFixtures
                .certificateWithKey("cvca.cvc-der",
                        CvcMutatedFixtures.keyWithFieldValue("cvca.cvc-der", 0x87, new byte[]{2}));

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("supported curve");
    }

    @Test
    void refusesTheSignature_whenTheKeyNamesTheSha1Algorithm() {
        // given
        CvcPublicKey dvKey = certificate("dv.cvc-der").body().publicKey();
        CvcPublicKey sha1Key = new CvcPublicKey("0.4.0.127.0.7.2.2.2.2.1", dvKey.point(), null);
        CvcCertificate terminal = certificate("terminal-00001.cvc-der");

        // when
        boolean valid = CvcCrypto.verify(terminal, sha1Key);

        // then
        assertThat(valid).isFalse();
    }

    @Test
    void namesTheSignatureAlgorithmOfTheKey_whenAskedForItsDisplayName() {
        // given
        CvcPublicKey key = certificate("terminal-00001.cvc-der").body().publicKey();

        // when
        String algorithm = CvcCrypto.signatureAlgorithmOf(key);

        // then
        assertThat(algorithm).isEqualTo("SHA256withECDSA");
    }
}
