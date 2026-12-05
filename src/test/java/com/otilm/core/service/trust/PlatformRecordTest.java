package com.otilm.core.service.trust;

import com.otilm.core.helpers.CertificateGeneratorHelper;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PlatformRecordTest {

    @Test
    void readsTheCertificate_whenThePemCarriesTextBeforeIt() throws Exception {
        // given — the text a PKCS#12 export writes before the block, which the platform accepts
        X509Certificate certificate = generateRootCa();
        byte[] exported = ("Bag Attributes\n    localKeyID: 01 00 00 00\nsubject=CN=Exported CA\n"
                + "issuer=CN=Exported CA\n" + encodePem(certificate)).getBytes(StandardCharsets.US_ASCII);

        // when
        Optional<X509Certificate> parsed = PlatformRecord.parse(exported);

        // then
        assertThat(parsed).contains(certificate);
    }

    @Test
    void readsTheFirstCertificate_whenThePemHoldsAChain() throws Exception {
        // given
        X509Certificate first = generateRootCa();
        byte[] chain = (encodePem(first) + encodePem(generateRootCa())).getBytes(StandardCharsets.US_ASCII);

        // when
        Optional<X509Certificate> parsed = PlatformRecord.parse(chain);

        // then
        assertThat(parsed).contains(first);
    }

    @Test
    void readsTheCertificate_whenTheContentIsDer() throws Exception {
        // given
        X509Certificate certificate = generateRootCa();

        // when
        Optional<X509Certificate> parsed = PlatformRecord.parse(certificate.getEncoded());

        // then
        assertThat(parsed).contains(certificate);
    }

    @Test
    void readsTheCertificate_whenDerHoldsPemHeaderTextInItsSubject() throws Exception {
        // given
        String subjectWithPemHeaderText = "CN=Platform CA -----BEGIN example";
        X509Certificate certificate = CertificateGeneratorHelper.generateCACertificate(null, subjectWithPemHeaderText);

        // when
        Optional<X509Certificate> parsed = PlatformRecord.parse(certificate.getEncoded());

        // then
        assertThat(parsed).contains(certificate);
    }

    @Test
    void readsNothing_whenThePemBlockIsNotACertificate() {
        // given
        byte[] notACertificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                .getBytes(StandardCharsets.US_ASCII);

        // when
        Optional<X509Certificate> parsed = PlatformRecord.parse(notACertificate);

        // then
        assertThat(parsed).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static X509Certificate generateRootCa() throws Exception {
        return CertificateGeneratorHelper.generateCACertificate(null, "CN=Platform CA " + UUID.randomUUID());
    }

    private static String encodePem(X509Certificate certificate) throws Exception {
        String body = Base64
                .getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(certificate.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    }
}
