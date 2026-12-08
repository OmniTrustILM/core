package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.util.CvcMutatedFixtures;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.otilm.core.util.CvcFixtures.certificate;
import static org.assertj.core.api.Assertions.assertThat;

/** What a chip checks of the place of a CVC in its chain: the roles of the certificates and the end of the chain. */
class CvcChainCheckTest {

    private static final String SHA256_RSA_KEY_OID = "0.4.0.127.0.7.2.2.2.1.2";
    private static final String SHA256_RSA = "SHA256withRSA";

    @ParameterizedTest
    @CsvSource({"dv.cvc-der,cvca.cvc-der", "terminal-00001.cvc-der,dv.cvc-der", "cvca.cvc-der,cvca.cvc-der"})
    void acceptsTheChain_whenTheIssuerMayIssueTheRoleOfTheCertificate(String subject, String issuer) {
        // given
        CvcCertificate certificate = certificate(subject);
        CvcCertificate issuingCertificate = certificate(issuer);

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(certificate, issuingCertificate, CertificateValidationStatus.VALID, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @ParameterizedTest
    @CsvSource({"dv.cvc-der,dv.cvc-der", "terminal-00001.cvc-der,cvca.cvc-der", "dv.cvc-der,terminal-00001.cvc-der"})
    void refusesTheChain_whenTheIssuerMayNotIssueTheRoleOfTheCertificate(String subject, String issuer) {
        // given
        CvcCertificate certificate = certificate(subject);
        CvcCertificate issuingCertificate = certificate(issuer);

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(certificate, issuingCertificate, CertificateValidationStatus.VALID, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INVALID);
        assertThat(check.getMessage()).contains("does not issue");
    }

    @Test
    void acceptsTheChain_whenACvcaLinkCertificateSwitchesTheDomainParameters() {
        // given
        byte[] keyOnAnotherCurve = CvcMutatedFixtures.keyOf("terminal-p384-00005.cvc-der");
        CvcCertificate link = CvcCodec
                .parseCertificate(CvcMutatedFixtures.certificateWithKey("rollover-link.cvc-der", keyOnAnotherCurve));
        CvcCertificate oldCvca = certificate("rollover-old-cvca.cvc-der");

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(link, oldCvca, CertificateValidationStatus.VALID, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void acceptsTheChain_whenAnRsaDocumentVerifierIsIssuedByAnRsaCvca() {
        // given
        KeyPair cvcaKey = CvcMutatedFixtures.newRsaKeyPair(2048);
        KeyPair dvKey = CvcMutatedFixtures.newRsaKeyPair(2048);
        CvcCertificate cvca = CvcCodec
                .parseCertificate(CvcMutatedFixtures.selfSignedRsaCvca(SHA256_RSA_KEY_OID, SHA256_RSA, cvcaKey));
        CvcCertificate dv = CvcCodec
                .parseCertificate(CvcMutatedFixtures
                        .rsaCertificate("SEXXXRSADV001", cvca.body().holderReference(),
                                CvcMutatedFixtures.DOMESTIC_DV_AUTHORIZATION, SHA256_RSA_KEY_OID, dvKey, SHA256_RSA,
                                cvcaKey));

        // when
        CertificateValidationCheckDto check = CvcChainCheck.chain(dv, cvca, CertificateValidationStatus.VALID, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void refusesTheChain_whenARsaDocumentVerifierIsIssuedByAnEllipticCurveCvca() {
        // given
        KeyPair dvKey = CvcMutatedFixtures.newRsaKeyPair(2048);
        CvcCertificate ellipticCurveCvca = certificate("cvca.cvc-der");
        CvcCertificate rsaDv = CvcCodec
                .parseCertificate(CvcMutatedFixtures
                        .rsaCertificate("SEXXXRSADV001", ellipticCurveCvca.body().holderReference(),
                                CvcMutatedFixtures.DOMESTIC_DV_AUTHORIZATION, SHA256_RSA_KEY_OID, dvKey, SHA256_RSA,
                                dvKey));

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(rsaDv, ellipticCurveCvca, CertificateValidationStatus.VALID, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INVALID);
        assertThat(check.getMessage()).contains("domain parameters");
    }

    @Test
    void acceptsTheChain_whenAnRsaCvcaLinkCertificateFollowsAnEllipticCurveCvca() {
        // given
        KeyPair linkKey = CvcMutatedFixtures.newRsaKeyPair(2048);
        CvcCertificate ellipticCurveCvca = certificate("cvca.cvc-der");
        CvcCertificate rsaLink = CvcCodec
                .parseCertificate(CvcMutatedFixtures
                        .rsaCertificate("SEXXXRSA00002", ellipticCurveCvca.body().holderReference(),
                                CvcMutatedFixtures.CVCA_AUTHORIZATION, SHA256_RSA_KEY_OID, linkKey, SHA256_RSA,
                                linkKey));

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(rsaLink, ellipticCurveCvca, CertificateValidationStatus.VALID, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void completesTheChain_whenTheCertificateIsASelfSignedCvca() {
        // given
        CvcCertificate cvca = certificate("cvca.cvc-der");

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(cvca, null, CertificateValidationStatus.NOT_CHECKED, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void refusesTheChain_whenTheSelfSignedCertificateIsNotACvca() {
        // given
        CvcCertificate selfSignedDv = CvcCodec.parseCertificate(CvcMutatedFixtures.selfSignedDocumentVerifier());

        // when
        CertificateValidationCheckDto check = CvcChainCheck
                .chain(selfSignedDv, null, CertificateValidationStatus.NOT_CHECKED, true);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INVALID);
        assertThat(check.getMessage()).contains("cannot be the root of a chain");
    }
}
