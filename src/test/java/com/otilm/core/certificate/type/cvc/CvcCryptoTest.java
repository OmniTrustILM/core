package com.otilm.core.certificate.type.cvc;

import com.otilm.core.util.CvcMutatedFixtures;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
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
}
