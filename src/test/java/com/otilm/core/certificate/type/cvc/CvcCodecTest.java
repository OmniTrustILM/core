package com.otilm.core.certificate.type.cvc;

import java.time.LocalDate;
import java.time.Month;
import java.util.Arrays;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static com.otilm.core.certificate.type.cvc.CvcFixtures.certificate;
import static com.otilm.core.certificate.type.cvc.CvcFixtures.read;
import static com.otilm.core.certificate.type.cvc.CvcFixtures.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CvcCodecTest {

    private static final String INSPECTION_SYSTEM_OID = "0.4.0.127.0.7.3.1.2.1";

    @Test
    void readsTheSelfSignedCvca_whenParsingTheCvcaCertificate() {
        // given
        byte[] content = read("cvca.cvc-der");

        // when
        CvcCertificate cvca = CvcCodec.parseCertificate(content);

        // then
        CvcBody body = cvca.body();
        assertThat(body.holderReference()).isEqualTo("SEILMCVCA00001");
        assertThat(body.authorityReference()).isEqualTo("SEILMCVCA00001");
        assertThat(body.authorization().role()).isEqualTo("cvca");
        assertThat(body.authorization().accessRights()).isEqualTo("03");
        assertThat(body.authorization().terminalType()).isEqualTo(INSPECTION_SYSTEM_OID);
        assertThat(body.effectiveDate()).isEqualTo(LocalDate.of(2026, Month.OCTOBER, 30));
        assertThat(body.expirationDate()).isEqualTo(LocalDate.of(2036, Month.OCTOBER, 27));
        assertThat(body.publicKey().parameters()).isNotNull();
        assertThat(cvca.encoded()).isEqualTo(content);
    }

    @Test
    void readsNoDomainParametersAndTheDvRole_whenParsingTheDvCertificate() {
        // given
        byte[] content = read("dv.cvc-der");

        // when
        CvcCertificate dv = CvcCodec.parseCertificate(content);

        // then
        assertThat(dv.body().holderReference()).isEqualTo("SEILMDV00001");
        assertThat(dv.body().authorityReference()).isEqualTo("SEILMCVCA00001");
        assertThat(dv.body().authorization().role()).isEqualTo("dv-domestic");
        assertThat(dv.body().publicKey().parameters()).isNull();
    }

    @Test
    void readsTheTerminalRoleAndDates_whenParsingATerminalCertificate() {
        // given
        byte[] content = read("terminal-00001.cvc-der");

        // when
        CvcCertificate terminal = CvcCodec.parseCertificate(content);

        // then
        assertThat(terminal.body().holderReference()).isEqualTo("SEILMTERM00001");
        assertThat(terminal.body().authorization().role()).isEqualTo("terminal");
        assertThat(terminal.body().publicKey().parameters()).isNull();
        assertThat(terminal.body().effectiveDate()).isEqualTo(LocalDate.of(2026, Month.OCTOBER, 30));
        assertThat(terminal.body().expirationDate()).isEqualTo(LocalDate.of(2027, Month.JANUARY, 28));
    }

    @Test
    void readsTheOldHolderAsAuthority_whenParsingALinkCertificate() {
        // given
        byte[] content = read("rollover-link.cvc-der");

        // when
        CvcCertificate link = CvcCodec.parseCertificate(content);

        // then
        assertThat(link.body().holderReference()).isEqualTo("SEILMRCVCA00002");
        assertThat(link.body().authorityReference()).isEqualTo("SEILMRCVCA00001");
    }

    @Test
    void readsAPlainRequest_whenParsingAnInitialRequest() {
        // given
        byte[] content = read("request-00001.cvreq");

        // when
        CvcRequest request = CvcCodec.parseRequest(content);

        // then
        assertThat(request.isAuthenticated()).isFalse();
        assertThat(request.body().holderReference()).isEqualTo("SEILMTERM00001");
        assertThat(request.body().authorityReference()).isEqualTo("SEILMDV00001");
        assertThat(request.body().authorization()).isNull();
        assertThat(request.body().effectiveDate()).isNull();
        assertThat(request.body().publicKey().parameters()).isNotNull();
        assertThat(request.encoded()).isEqualTo(content);
    }

    @Test
    void readsTheOuterReference_whenParsingAnAuthenticatedRequest() {
        // given
        byte[] content = read("request-authenticated-00004.cvreq");

        // when
        CvcRequest request = CvcCodec.parseRequest(content);

        // then
        assertThat(request.isAuthenticated()).isTrue();
        assertThat(request.outerAuthorityReference()).isEqualTo("SEILMTERM00002");
        assertThat(request.body().holderReference()).isEqualTo("SEILMTERM00004");
    }

    @Test
    void tellsCertificatesFromRequests_whenSniffingTheKind() {
        // given
        byte[] certificate = read("terminal-00001.cvc-der");
        byte[] plainRequest = read("request-00001.cvreq");
        byte[] authenticatedRequest = read("request-authenticated-00004.cvreq");
        byte[] notCvc = new byte[]{0x30, 0x03, 0x02, 0x01, 0x01};

        // when
        CvcCodec.Kind certificateKind = CvcCodec.kindOf(certificate);
        CvcCodec.Kind plainKind = CvcCodec.kindOf(plainRequest);
        CvcCodec.Kind authenticatedKind = CvcCodec.kindOf(authenticatedRequest);
        CvcCodec.Kind otherKind = CvcCodec.kindOf(notCvc);

        // then
        assertThat(certificateKind).isEqualTo(CvcCodec.Kind.CERTIFICATE);
        assertThat(plainKind).isEqualTo(CvcCodec.Kind.REQUEST);
        assertThat(authenticatedKind).isEqualTo(CvcCodec.Kind.REQUEST);
        assertThat(otherKind).isEqualTo(CvcCodec.Kind.NONE);
    }

    @Test
    void refusesTheContent_whenTheCertificateIsTruncated() {
        // given
        byte[] content = read("terminal-00001.cvc-der");
        byte[] truncated = Arrays.copyOf(content, content.length - 10);

        // when
        var parsing = (org.assertj.core.api.ThrowableAssert.ThrowingCallable) () -> CvcCodec
                .parseCertificate(truncated);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class);
    }

    @Test
    void refusesTheContent_whenARequestIsParsedAsACertificate() {
        // given
        byte[] content = read("request-00001.cvreq");

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class);
    }

    @Test
    void refusesTheCertificate_whenItHasNoAuthorityReference() {
        // given
        int authorityReferenceTag = 0x42;
        byte[] content = CvcBuilder.certificateWithout("terminal-00001.cvc-der", authorityReferenceTag);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("authority");
    }

    @Test
    void readsTheRequest_whenItCarriesExtensions() {
        // given
        byte[] content = CvcBuilder.requestWithExtensions("request-00001.cvreq");

        // when
        CvcRequest parsed = CvcCodec.parseRequest(content);

        // then
        assertThat(parsed.body().holderReference()).isEqualTo("SEILMTERM00001");
        assertThat(CvcCodec.kindOf(content)).isEqualTo(CvcCodec.Kind.REQUEST);
    }

    @Test
    void doesNotClaimTheContent_whenItOnlyStartsWithTheTagOfAnAuthenticatedRequest() {
        // given
        byte[] otherData = new byte[]{0x67, 0x03, 0x02, 0x01, 0x01};

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(otherData);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.NONE);
    }
}
