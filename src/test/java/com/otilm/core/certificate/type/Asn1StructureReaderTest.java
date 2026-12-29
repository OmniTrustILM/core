package com.otilm.core.certificate.type;

import com.otilm.api.model.core.certificate.Asn1NodeDto;
import java.io.IOException;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralizedTime;
import org.bouncycastle.asn1.DERGraphicString;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERNumericString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERT61String;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTCTime;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DERUniversalString;
import org.bouncycastle.asn1.DERVisibleString;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Asn1StructureReaderTest {

    private static final Date TIME = Date.from(Instant.parse("2026-12-29T08:30:00Z"));

    @ParameterizedTest
    @MethodSource("elementsWithAReadableValue")
    void readsTheTypeAndTheValue(ASN1Encodable element, String type, String value) throws Exception {
        // when
        Asn1NodeDto node = read(element);

        // then
        assertThat(node.getType()).isEqualTo(type);
        assertThat(node.getValue()).isEqualTo(value);
        assertThat(node.getHex()).isNull();
        assertThat(node.getChildren()).isNull();
    }

    private static Stream<Arguments> elementsWithAReadableValue() {
        return Stream
                .of(Arguments.of(new ASN1Integer(-5), "INTEGER", "-5"),
                        Arguments.of(new ASN1Integer(Long.MAX_VALUE), "INTEGER", "9223372036854775807"),
                        Arguments.of(new ASN1Enumerated(2), "ENUMERATED", "2"),
                        Arguments.of(ASN1Boolean.TRUE, "BOOLEAN", "TRUE"),
                        Arguments.of(ASN1Boolean.FALSE, "BOOLEAN", "FALSE"),
                        Arguments.of(DERNull.INSTANCE, "NULL", null),
                        Arguments.of(new DERUTCTime(TIME), "UTCTime", "2026-12-29T08:30:00Z"),
                        Arguments.of(new DERGeneralizedTime(TIME), "GeneralizedTime", "2026-12-29T08:30:00Z"),
                        Arguments.of(new DERUTF8String("Žluť"), "UTF8String", "Žluť"),
                        Arguments.of(new DERPrintableString("CZ"), "PrintableString", "CZ"),
                        Arguments.of(new DERIA5String("a@example.com"), "IA5String", "a@example.com"),
                        Arguments.of(new DERT61String("text"), "TeletexString", "text"),
                        Arguments.of(new DERUniversalString(new byte[]{0, 0, 1, 125}), "UniversalString", "Ž"),
                        Arguments.of(new DERBMPString("text"), "BMPString", "text"),
                        Arguments.of(new DERNumericString("123"), "NumericString", "123"),
                        Arguments.of(new DERVisibleString("text"), "VisibleString", "text"));
    }

    @Test
    void readsTheElementsOfASequenceAndASetInTheirOrder() throws Exception {
        // when
        Asn1NodeDto node = read(sequence(new DERSet(new ASN1Integer(1)), new DERSequence()));

        // then
        assertThat(node.getType()).isEqualTo("SEQUENCE");
        assertThat(node.getChildren()).extracting(Asn1NodeDto::getType).containsExactly("SET", "SEQUENCE");
        assertThat(node.getChildren().get(0).getChildren()).extracting(Asn1NodeDto::getValue).containsExactly("1");
        assertThat(node.getChildren().get(1).getChildren()).isEmpty();
    }

    @Test
    void namesAnObjectIdentifier_whenItIsKnown() throws Exception {
        // when
        Asn1NodeDto known = read(new ASN1ObjectIdentifier("2.5.29.17"));
        Asn1NodeDto unknown = read(new ASN1ObjectIdentifier("1.2.3.4.5.999"));

        // then
        assertThat(known.getValue()).isEqualTo("2.5.29.17");
        assertThat(known.getName()).isEqualTo("Subject Alternative Name");
        assertThat(unknown.getValue()).isEqualTo("1.2.3.4.5.999");
        assertThat(unknown.getName()).isNull();
    }

    @Test
    void readsANumberLongerThan64BitsAsBytes() throws Exception {
        // given
        BigInteger value = new BigInteger("ff00112233445566", 16);

        // when
        Asn1NodeDto node = read(new ASN1Integer(value));
        Asn1NodeDto enumerated = read(new ASN1Enumerated(value));

        // then
        assertThat(node.getHex()).isEqualTo("00ff00112233445566");
        assertThat(enumerated.getHex()).isEqualTo("00ff00112233445566");
        assertThat(node.getValue()).isNull();
    }

    @Test
    void readsAShortBitStringAsItsBits() throws Exception {
        // when
        Asn1NodeDto node = read(new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));

        // then
        assertThat(node.getType()).isEqualTo("BIT STRING");
        assertThat(node.getValue()).isEqualTo("101");
        assertThat(node.getHex()).isEqualTo("a0");
    }

    @Test
    void readsAnElementOfAnUnknownTypeAsItsEncoding() throws Exception {
        // when
        Asn1NodeDto node = read(new DERGraphicString("ab".getBytes()));

        // then
        assertThat(node.getType()).isEqualTo("OTHER");
        assertThat(node.getHex()).isEqualTo("19026162");
    }

    // ── Tags ─────────────────────────────────────────────────────────────────

    @Test
    void showsWhatATagHolds() throws Exception {
        // given
        ASN1Integer one = new ASN1Integer(1);

        // when
        Asn1NodeDto explicit = read(new DERTaggedObject(true, 0, one));
        Asn1NodeDto implicitSequence = read(new DERTaggedObject(false, 3, sequence(one, one)));
        Asn1NodeDto application = read(new DERTaggedObject(true, BERTags.APPLICATION, 1, one));
        Asn1NodeDto privateTag = read(new DERTaggedObject(true, BERTags.PRIVATE, 2, one));

        // then
        assertThat(explicit.getType()).isEqualTo("[0]");
        assertThat(explicit.getChildren()).extracting(Asn1NodeDto::getValue).containsExactly("1");
        assertThat(implicitSequence.getType()).isEqualTo("[3]");
        assertThat(implicitSequence.getChildren()).extracting(Asn1NodeDto::getValue).containsExactly("1", "1");
        assertThat(application.getType()).isEqualTo("[APPLICATION 1]");
        assertThat(privateTag.getType()).isEqualTo("[PRIVATE 2]");
    }

    @Test
    void readsAnImplicitlyTaggedValueAsBytes_andAsTextWhenItIsPrintable() throws Exception {
        // when
        Asn1NodeDto name = read(new DERTaggedObject(false, 2, new DERIA5String("example.com")));
        Asn1NodeDto address = read(new DERTaggedObject(false, 7, new DEROctetString(new byte[]{127, 0, 0, 1})));
        Asn1NodeDto empty = read(new DERTaggedObject(false, 1, DERNull.INSTANCE));

        // then
        assertThat(name.getValue()).isEqualTo("example.com");
        assertThat(name.getHex()).isEqualTo("6578616d706c652e636f6d");
        assertThat(address.getValue()).isNull();
        assertThat(address.getHex()).isEqualTo("7f000001");
        assertThat(empty.getValue()).isNull();
        assertThat(empty.getHex()).isEmpty();
    }

    // ── Structures encoded in strings ────────────────────────────────────────

    @Test
    void readsTheElementEncodedInAnOctetString() throws Exception {
        // given — a subject key identifier, whose own value only looks like an element
        byte[] keyIdentifier = {4, 1, 7};
        byte[] extensionValue = new DEROctetString(keyIdentifier).getEncoded();

        // when
        Asn1NodeDto node = read(new DEROctetString(extensionValue));

        // then
        assertThat(node.getHex()).isEqualTo("0403040107");
        Asn1NodeDto identifier = node.getChildren().getFirst();
        assertThat(identifier.getType()).isEqualTo("OCTET STRING");
        assertThat(identifier.getHex()).isEqualTo("040107");
        assertThat(identifier.getChildren()).isNull();
    }

    @Test
    void readsOnlyASequenceInABitString() throws Exception {
        // given — an EC point can start like an octet string, and unused bits belong to no structure
        byte[] sequence = sequence(new ASN1Integer(65536)).getEncoded();
        byte[] point = new byte[65];
        point[0] = 4;
        point[1] = 63;

        // when
        Asn1NodeDto rsaKey = read(new DERBitString(sequence(new ASN1Integer(65537)).getEncoded()));
        Asn1NodeDto ecKey = read(new DERBitString(point));
        Asn1NodeDto partial = read(new DERBitString(sequence, 1));

        // then
        assertThat(partial.getChildren()).isNull();
        assertThat(rsaKey.getChildren()).extracting(Asn1NodeDto::getType).containsExactly("SEQUENCE");
        assertThat(ecKey.getHex()).isEqualTo(HexFormat.of().formatHex(point));
        assertThat(ecKey.getChildren()).isNull();
    }

    @Test
    void stopsReadingStructuresEncodedInEachOther() throws Exception {
        // given
        ASN1Encodable element = new ASN1Integer(1);
        for (int level = 0; level < 10; level++) {
            element = sequence(new DEROctetString(element.toASN1Primitive().getEncoded()));
        }

        // when
        Asn1NodeDto node = read(element);

        // then
        int levels = 0;
        for (Asn1NodeDto each = node; each.getChildren() != null; each = each.getChildren().getFirst()) {
            levels += each.getType().equals("OCTET STRING") ? 1 : 0;
        }
        assertThat(levels).isEqualTo(4);
    }

    @Test
    void refusesAStructureOfTooManyElements_andLeavesAnEncodedOneAsBytes() throws Exception {
        // given
        ASN1Encodable[] elements = new ASN1Encodable[10_000];
        Arrays.fill(elements, DERNull.INSTANCE);
        DERSequence tooMany = sequence(elements);

        // when
        ThrowingCallable read = () -> read(tooMany);
        Asn1NodeDto holder = read(sequence(new DEROctetString(tooMany.getEncoded()), new ASN1Integer(1)));

        // then
        assertThatThrownBy(read).isInstanceOf(IOException.class).hasMessageContaining("10000 elements");
        assertThat(holder.getChildren()).extracting(Asn1NodeDto::getType).containsExactly("OCTET STRING", "INTEGER");
        assertThat(holder.getChildren().getFirst().getChildren()).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Asn1NodeDto read(ASN1Encodable element) throws IOException {
        return Asn1StructureReader.read(element.toASN1Primitive().getEncoded());
    }

    private static DERSequence sequence(ASN1Encodable... elements) {
        return new DERSequence(elements);
    }
}
