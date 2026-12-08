package com.otilm.core.certificate.type.cvc;

import com.otilm.core.util.CvcMutatedFixtures;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.Month;
import java.util.Arrays;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static com.otilm.core.util.CvcFixtures.certificate;
import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.CvcFixtures.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;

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
    void tellsACertificate_whenSniffingTheKindOfACertificate() {
        // given
        byte[] certificate = read("terminal-00001.cvc-der");

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(certificate);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.CERTIFICATE);
    }

    @Test
    void tellsARequest_whenSniffingTheKindOfAPlainRequest() {
        // given
        byte[] plainRequest = read("request-00001.cvreq");

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(plainRequest);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.REQUEST);
    }

    @Test
    void tellsARequest_whenSniffingTheKindOfAnAuthenticatedRequest() {
        // given
        byte[] authenticatedRequest = read("request-authenticated-00004.cvreq");

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(authenticatedRequest);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.REQUEST);
    }

    @Test
    void tellsNone_whenSniffingTheKindOfOtherData() {
        // given
        byte[] notCvc = {0x30, 0x03, 0x02, 0x01, 0x01};

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(notCvc);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.NONE);
    }

    @Test
    void tellsInvalid_whenSniffingTheKindOfACertificateThatIsCutOff() {
        // given
        byte[] content = read("terminal-00001.cvc-der");
        byte[] truncated = Arrays.copyOf(content, content.length - 10);

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(truncated);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.INVALID);
    }

    @Test
    void refusesTheContent_whenTheCertificateIsTruncated() {
        // given
        byte[] content = read("terminal-00001.cvc-der");
        byte[] truncated = Arrays.copyOf(content, content.length - 10);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(truncated);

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
        byte[] content = CvcMutatedFixtures.certificateWithout("terminal-00001.cvc-der", authorityReferenceTag);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("authority");
    }

    @Test
    void readsTheRequest_whenItCarriesExtensions() {
        // given
        byte[] content = CvcMutatedFixtures.requestWithExtensions("request-00001.cvreq");

        // when
        CvcRequest parsed = CvcCodec.parseRequest(content);

        // then
        assertThat(parsed.body().holderReference()).isEqualTo("SEILMTERM00001");
        assertThat(CvcCodec.kindOf(content)).isEqualTo(CvcCodec.Kind.REQUEST);
    }

    @Test
    void doesNotClaimTheContent_whenItOnlyStartsWithTheTagOfAnAuthenticatedRequest() {
        // given
        byte[] otherData = {0x67, 0x03, 0x02, 0x01, 0x01};

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(otherData);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.NONE);
    }

    @Test
    void refusesTheKey_whenItRepeatsThePublicPoint() {
        // given
        byte[] point = {0x04, 0x01, 0x02};
        byte[] key = CvcMutatedFixtures.keyWithTwoMoreOf("terminal-00001.cvc-der", 0x86, point);
        byte[] content = CvcMutatedFixtures.certificateWithKey("terminal-00001.cvc-der", key);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("unexpected");
    }

    @Test
    void refusesTheKey_whenItRepeatsTheBasePoint() {
        // given
        byte[] basePoint = {0x04, 0x01, 0x02};
        byte[] key = CvcMutatedFixtures.keyWithTwoMoreOf("terminal-00001.cvc-der", 0x84, basePoint);
        byte[] content = CvcMutatedFixtures.certificateWithKey("terminal-00001.cvc-der", key);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("unexpected");
    }

    @Test
    void refusesTheKey_whenItHoldsMoreObjectsThanAKeyCan() {
        // given
        byte[] key = CvcMutatedFixtures.keyWithRepeatedField("cvca.cvc-der", 0x86);
        byte[] content = CvcMutatedFixtures.certificateWithKey("cvca.cvc-der", key);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("more objects");
    }

    @ParameterizedTest
    @MethodSource("malformedCertificates")
    void refusesTheCertificate_whenItIsMalformed(byte[] content) {
        // given — a certificate with one of its parts missing, misplaced or out of range

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseCertificate(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class);
    }

    @Test
    void readsTheMnemonic_whenTheHolderReferenceHasAnAccentedLetter() {
        // given
        String reference = "DEB\u00dcRO00001";
        byte[] content = CvcMutatedFixtures
                .certificateWithFieldValue("terminal-00001.cvc-der", 0x5F20,
                        reference.getBytes(StandardCharsets.ISO_8859_1));

        // when
        CvcCertificate parsed = CvcCodec.parseCertificate(content);

        // then
        assertThat(parsed.body().holderReference()).isEqualTo(reference);
    }

    @Test
    void tellsInvalid_whenTheKeyAlgorithmIdentifierIsMalformed() {
        // given
        byte[] key = CvcMutatedFixtures
                .tlv(0x7F49, CvcMutatedFixtures.tlv(0x06), CvcMutatedFixtures.tlv(0x86, new byte[]{4, 1, 2}));
        byte[] content = CvcMutatedFixtures.certificateWithKey("terminal-00001.cvc-der", key);

        // when
        CvcCodec.Kind kind = CvcCodec.kindOf(content);

        // then
        assertThat(kind).isEqualTo(CvcCodec.Kind.INVALID);
    }

    @Test
    void readsTheKey_whenTheCofactorIsOmitted() {
        // given
        byte[] key = CvcMutatedFixtures.keyWithoutField("cvca.cvc-der", 0x87);
        byte[] content = CvcMutatedFixtures.certificateWithKey("cvca.cvc-der", key);

        // when
        CvcCertificate parsed = CvcCodec.parseCertificate(content);

        // then
        assertThat(parsed.body().publicKey().parameters()).isNotNull();
    }

    @Test
    void readsTheRequest_whenItsExtensionTemplateHoldsAnIdentifierAndContextSpecificObjects() {
        // given
        byte[] extensions = CvcMutatedFixtures
                .tlv(0x65,
                        CvcMutatedFixtures
                                .tlv(0x73, CvcMutatedFixtures.tlv(0x06, new byte[]{0x2A, 0x03}),
                                        CvcMutatedFixtures.tlv(0x81, new byte[]{1})));
        byte[] content = CvcMutatedFixtures.requestWithExtensions("request-00001.cvreq", extensions);

        // when
        CvcRequest parsed = CvcCodec.parseRequest(content);

        // then
        assertThat(parsed.body().holderReference()).isEqualTo("SEILMTERM00001");
    }

    @Test
    void readsTheRequest_whenItCarriesMoreThanEightExtensions() {
        // given
        byte[][] templates = new byte[9][];
        Arrays
                .setAll(templates,
                        i -> CvcMutatedFixtures
                                .tlv(0x73, CvcMutatedFixtures.tlv(0x06, new byte[]{0x2A, 0x03}),
                                        CvcMutatedFixtures.tlv(0x81, new byte[]{1})));
        byte[] content = CvcMutatedFixtures
                .requestWithExtensions("request-00001.cvreq", CvcMutatedFixtures.tlv(0x65, templates));

        // when
        CvcRequest parsed = CvcCodec.parseRequest(content);

        // then
        assertThat(parsed.body().holderReference()).isEqualTo("SEILMTERM00001");
    }

    @Test
    void readsTheRequest_whenAnExtensionObjectHasAContextSpecificTagOfTwoBytes() {
        // given
        byte[] extensions = CvcMutatedFixtures
                .tlv(0x65,
                        CvcMutatedFixtures
                                .tlv(0x73, CvcMutatedFixtures.tlv(0x06, new byte[]{0x2A, 0x03}),
                                        CvcMutatedFixtures.tlv(0x9F20, new byte[]{1})));
        byte[] content = CvcMutatedFixtures.requestWithExtensions("request-00001.cvreq", extensions);

        // when
        CvcRequest parsed = CvcCodec.parseRequest(content);

        // then
        assertThat(parsed.body().holderReference()).isEqualTo("SEILMTERM00001");
    }

    @Test
    void refusesTheRequest_whenItsExtensionTemplateHoldsAnObjectThatIsNotContextSpecific() {
        // given
        byte[] extensions = CvcMutatedFixtures
                .tlv(0x65,
                        CvcMutatedFixtures
                                .tlv(0x73, CvcMutatedFixtures.tlv(0x06, new byte[]{0x2A, 0x03}),
                                        CvcMutatedFixtures.tlv(0x04, new byte[]{1})));
        byte[] content = CvcMutatedFixtures.requestWithExtensions("request-00001.cvreq", extensions);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseRequest(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("extensions");
    }

    @Test
    void refusesTheRequest_whenItsExtensionTemplateHoldsOnlyTheIdentifier() {
        // given
        byte[] extensions = CvcMutatedFixtures
                .tlv(0x65, CvcMutatedFixtures.tlv(0x73, CvcMutatedFixtures.tlv(0x06, new byte[]{0x2A, 0x03})));
        byte[] content = CvcMutatedFixtures.requestWithExtensions("request-00001.cvreq", extensions);

        // when
        ThrowingCallable parsing = () -> CvcCodec.parseRequest(content);

        // then
        assertThatThrownBy(parsing).isInstanceOf(CvcFormatException.class).hasMessageContaining("extensions");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] joined = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, joined, first.length, second.length);
        return joined;
    }

    private static byte[] createOffTheCurvePoint() {
        byte[] point = new byte[65];
        Arrays.fill(point, (byte) 1);
        point[0] = 0x04;
        return point;
    }

    private static byte[] createCertificateWithExtensions(byte[] extensions) {
        CvcCertificate certificate = certificate("terminal-00001.cvc-der");
        byte[] fields = BerTlv.readSingle(certificate.body().encoded()).value();
        byte[] body = concat(fields, extensions);
        return CvcMutatedFixtures
                .tlv(0x7F21, CvcMutatedFixtures.tlv(0x7F4E, body),
                        CvcMutatedFixtures.tlv(0x5F37, certificate.signature()));
    }

    private static byte[][] createNineEmptyObjects() {
        byte[][] objects = new byte[9][];
        Arrays.setAll(objects, i -> CvcMutatedFixtures.tlv(0x42));
        return objects;
    }

    private static Stream<Arguments> malformedCertificates() {
        String sample = "terminal-00001.cvc-der";
        byte[] other = CvcMutatedFixtures.tlv(0x30, new byte[]{0x02, 0x01, 0x01});
        byte[] rsaKey = CvcMutatedFixtures
                .tlv(0x7F49, new byte[]{0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x01});
        byte[] otherKey = CvcMutatedFixtures.tlv(0x7F49, new byte[]{0x06, 0x03, 0x2A, 0x03, 0x04});
        return Stream
                .of(arguments(named("is not a certificate object", other)),
                        arguments(named("has an empty key algorithm identifier",
                                CvcMutatedFixtures
                                        .certificateWithKey(sample,
                                                CvcMutatedFixtures
                                                        .tlv(0x7F49, CvcMutatedFixtures.tlv(0x06),
                                                                CvcMutatedFixtures.tlv(0x86, new byte[]{4, 1, 2}))))),
                        arguments(named("has an empty terminal type identifier",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x7F4C,
                                                concat(CvcMutatedFixtures.tlv(0x06),
                                                        CvcMutatedFixtures.tlv(0x53, new byte[]{3}))))),
                        arguments(named("has the SHA-1 key algorithm",
                                CvcMutatedFixtures
                                        .certificateWithKey(sample,
                                                CvcMutatedFixtures.keyWithOid(sample, "0.4.0.127.0.7.2.2.2.2.1")))),
                        arguments(named("has an unknown key algorithm under the ECDSA identifier",
                                CvcMutatedFixtures
                                        .certificateWithKey(sample,
                                                CvcMutatedFixtures.keyWithOid(sample, "0.4.0.127.0.7.2.2.2.2.9")))),
                        arguments(named("has a lowercase country in a reference",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F20,
                                                "seILMTERM00001".getBytes(StandardCharsets.ISO_8859_1)))),
                        arguments(named("has a digit in the country of a reference",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F20,
                                                "S1ILMTERM00001".getBytes(StandardCharsets.ISO_8859_1)))),
                        arguments(named("has a lowercase letter in the sequence of a reference",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F20,
                                                "SEILMTERM0000a".getBytes(StandardCharsets.ISO_8859_1)))),
                        arguments(named("has punctuation in the sequence of a reference",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F20,
                                                "SEILMTERM0000-".getBytes(StandardCharsets.ISO_8859_1)))),
                        arguments(named("has five bytes of authorization for an inspection system", CvcMutatedFixtures
                                .certificateWithFieldValue(sample, 0x7F4C,
                                        concat(CvcMutatedFixtures.tlv(0x06, new byte[]{4, 0, 127, 0, 7, 3, 1, 2, 1}),
                                                CvcMutatedFixtures.tlv(0x53, new byte[]{3, 0, 0, 0, 0}))))),
                        arguments(named("has one byte of authorization for an authentication terminal",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x7F4C,
                                                concat(CvcMutatedFixtures
                                                        .tlv(0x06, new byte[]{4, 0, 127, 0, 7, 3, 1, 2, 2}),
                                                        CvcMutatedFixtures.tlv(0x53, new byte[]{3}))))),
                        arguments(named("has a base point that is not on the curve", CvcMutatedFixtures
                                .certificateWithKey("cvca.cvc-der",
                                        CvcMutatedFixtures
                                                .keyWithFieldValue("cvca.cvc-der", 0x84, createOffTheCurvePoint())))),
                        arguments(named("has only one of the domain parameters",
                                CvcMutatedFixtures
                                        .certificateWithKey("cvca.cvc-der",
                                                CvcMutatedFixtures.keyKeeping("cvca.cvc-der", 0x81, 0x86)))),
                        arguments(named("has its domain parameters in another order",
                                CvcMutatedFixtures
                                        .certificateWithKey("cvca.cvc-der",
                                                CvcMutatedFixtures.keyWithExchanged("cvca.cvc-der", 0x81, 0x82)))),
                        arguments(named("has an extension template without an identifier",
                                createCertificateWithExtensions(CvcMutatedFixtures
                                        .tlv(0x65,
                                                CvcMutatedFixtures
                                                        .tlv(0x73, CvcMutatedFixtures.tlv(0x80, new byte[]{1})))))),
                        arguments(named("has an empty profile identifier",
                                CvcMutatedFixtures.certificateWithFieldValue(sample, 0x5F29, new byte[0]))),
                        arguments(named("has another profile identifier than version 1",
                                CvcMutatedFixtures.certificateWithFieldValue(sample, 0x5F29, new byte[]{1}))),
                        arguments(named("holds more objects than a certificate can",
                                CvcMutatedFixtures.tlv(0x7F21, createNineEmptyObjects()))),
                        arguments(named("has no profile identifier",
                                CvcMutatedFixtures.certificateWithout(sample, 0x5F29))),
                        arguments(named("has no holder reference",
                                CvcMutatedFixtures.certificateWithout(sample, 0x5F20))),
                        arguments(
                                named("has no effective date", CvcMutatedFixtures.certificateWithout(sample, 0x5F25))),
                        arguments(named("has an RSA key without a modulus and an exponent",
                                CvcMutatedFixtures.certificateWithKey(sample, rsaKey))),
                        arguments(named("has a key of another algorithm",
                                CvcMutatedFixtures.certificateWithKey(sample, otherKey))),
                        arguments(named("has a date with a character that is no digit",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F25, new byte[]{2, 6, 1, 0, 3, 'x'}))),
                        arguments(named("has a date of another length",
                                CvcMutatedFixtures.certificateWithFieldValue(sample, 0x5F25, new byte[]{2, 6, 1}))),
                        arguments(named("has a date that is no calendar date",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F25, new byte[]{2, 6, 1, 3, 3, 0}))),
                        arguments(named("expires before it is effective",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F24, new byte[]{2, 6, 1, 0, 2, 9}))),
                        arguments(named("has a holder reference that is too short",
                                CvcMutatedFixtures
                                        .certificateWithFieldValue(sample, 0x5F20,
                                                "SE1".getBytes(StandardCharsets.ISO_8859_1)))));
    }
}
