package com.otilm.core.certificate.type.cvc;

import org.junit.jupiter.api.Test;

import static com.otilm.core.certificate.type.cvc.CvcFixtures.certificate;
import static com.otilm.core.certificate.type.cvc.CvcFixtures.request;
import static org.assertj.core.api.Assertions.assertThat;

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

    @Test
    void infersTheCurveFromThePoint_whenTheKeyCarriesNoParameters() {
        // given
        CvcPublicKey p256 = certificate("terminal-00001.cvc-der").body().publicKey();
        CvcPublicKey p384 = certificate("terminal-p384-00005.cvc-der").body().publicKey();

        // when
        String p256Curve = CvcCrypto.curveOf(p256);
        String p384Curve = CvcCrypto.curveOf(p384);

        // then
        assertThat(p256Curve).isEqualTo("secp256r1");
        assertThat(p384Curve).isEqualTo("secp384r1");
    }

    @Test
    void verifiesTheWholeChain_whenEachCertificateIsCheckedWithItsIssuersKey() {
        // given
        CvcCertificate cvca = certificate("cvca.cvc-der");
        CvcCertificate dv = certificate("dv.cvc-der");
        CvcCertificate terminal = certificate("terminal-00001.cvc-der");

        // when
        boolean cvcaSelfSigned = CvcCrypto.verify(cvca, cvca.body().publicKey());
        boolean dvByCvca = CvcCrypto.verify(dv, cvca.body().publicKey());
        boolean terminalByDv = CvcCrypto.verify(terminal, dv.body().publicKey());

        // then
        assertThat(cvcaSelfSigned).isTrue();
        assertThat(dvByCvca).isTrue();
        assertThat(terminalByDv).isTrue();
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

    @Test
    void verifiesTheInnerSignature_whenTheRequestIsSelfSigned() {
        // given
        CvcRequest plain = request("request-00001.cvreq");
        CvcRequest p384 = request("request-p384-00005.cvreq");

        // when
        boolean plainValid = CvcCrypto.verifyInner(plain);
        boolean p384Valid = CvcCrypto.verifyInner(p384);

        // then
        assertThat(plainValid).isTrue();
        assertThat(p384Valid).isTrue();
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
}
