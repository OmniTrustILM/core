package com.otilm.core.certificate.type.cvc;

import org.junit.jupiter.api.Test;

import static com.otilm.core.util.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;

/** What a CVC object holds is the content of its bytes, so two objects read from the same bytes are equal. */
class CvcValueObjectsTest {

    @Test
    void equalsTheCertificateReadFromTheSameBytes_whenTheBytesAreACopy() {
        // given
        byte[] content = read("cvca.cvc-der");

        // when
        CvcCertificate first = CvcCodec.parseCertificate(content);
        CvcCertificate second = CvcCodec.parseCertificate(content.clone());

        // then
        assertThat(first).isEqualTo(second).hasSameHashCodeAs(second);
    }

    @Test
    void differsFromTheCertificateReadFromOtherBytes_whenTheContentDiffers() {
        // given
        CvcCertificate cvca = CvcCodec.parseCertificate(read("cvca.cvc-der"));
        CvcCertificate dv = CvcCodec.parseCertificate(read("dv.cvc-der"));

        // when
        boolean equal = cvca.equals(dv);

        // then
        assertThat(equal).isFalse();
    }

    @Test
    void equalsTheRequestReadFromTheSameBytes_whenTheBytesAreACopy() {
        // given
        byte[] content = read("request-authenticated-00004.cvreq");

        // when
        CvcRequest first = CvcCodec.parseRequest(content);
        CvcRequest second = CvcCodec.parseRequest(content.clone());

        // then
        assertThat(first).isEqualTo(second).hasSameHashCodeAs(second);
    }

    @Test
    void equalsTheKeyAndItsParameters_whenTheyAreReadFromTheSameBytes() {
        // given
        byte[] content = read("cvca.cvc-der");

        // when
        CvcPublicKey first = CvcCodec.parseCertificate(content).body().publicKey();
        CvcPublicKey second = CvcCodec.parseCertificate(content.clone()).body().publicKey();

        // then
        assertThat(first).isEqualTo(second).hasSameHashCodeAs(second);
        assertThat(first.parameters()).isEqualTo(second.parameters()).hasSameHashCodeAs(second.parameters());
    }

    @Test
    void equalsTheBody_whenItIsReadFromTheSameBytes() {
        // given
        byte[] content = read("terminal-00001.cvc-der");

        // when
        CvcBody first = CvcCodec.parseCertificate(content).body();
        CvcBody second = CvcCodec.parseCertificate(content.clone()).body();

        // then
        assertThat(first).isEqualTo(second).hasSameHashCodeAs(second);
    }

    @Test
    void equalsTheObject_whenItIsReadFromTheSameBytes() {
        // given
        byte[] content = read("terminal-00001.cvc-der");

        // when
        BerTlv first = BerTlv.readSingle(content);
        BerTlv second = BerTlv.readSingle(content.clone());

        // then
        assertThat(first).isEqualTo(second).hasSameHashCodeAs(second);
    }

    @Test
    void namesTheHolderAndTheAuthority_whenTheBodyIsPrinted() {
        // given
        CvcBody body = CvcCodec.parseCertificate(read("terminal-00001.cvc-der")).body();

        // when
        String printed = body.toString();

        // then
        assertThat(printed).contains("SEILMTERM00001").contains("SEILMDV00001");
    }

    @Test
    void namesTheAuthenticatingReference_whenTheRequestIsPrinted() {
        // given
        CvcRequest request = CvcCodec.parseRequest(read("request-authenticated-00004.cvreq"));

        // when
        String printed = request.toString();

        // then
        assertThat(printed).contains("SEILMTERM00002");
    }

    @Test
    void namesTheObjectByItsTag_whenItIsPrinted() {
        // given
        BerTlv object = BerTlv.readSingle(read("terminal-00001.cvc-der"));

        // when
        String printed = object.toString();

        // then
        assertThat(printed).contains("7f21");
    }

    @Test
    void namesTheKeyAndTheCertificate_whenTheyArePrinted() {
        // given
        CvcCertificate certificate = CvcCodec.parseCertificate(read("cvca.cvc-der"));

        // when
        String printedKey = certificate.body().publicKey().toString();
        String printedParameters = certificate.body().publicKey().parameters().toString();
        String printedCertificate = certificate.toString();

        // then
        assertThat(printedKey).contains("parameters=true");
        assertThat(printedParameters).contains("order=");
        assertThat(printedCertificate).contains("SEILMCVCA00001");
    }
}
