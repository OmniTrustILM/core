package com.otilm.core.certificate.type;

import com.otilm.api.model.core.certificate.Asn1NodeDto;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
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
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;

class Asn1StructureReaderTest {

    private static final Date TIME = Date.from(Instant.parse("2026-12-29T08:30:00Z"));

    @ParameterizedTest
    @MethodSource("elementsWithAReadableValue")
    void readsTheTypeAndTheValue(ASN1Encodable element, String type, String value) throws Exception {
        // given — an element whose value has a readable form

        // when
        Asn1NodeDto node = read(element);

        // then
        assertThat(node.getType()).isEqualTo(type);
        assertThat(node.getValue()).isEqualTo(value);
        assertThat(node.getHex()).isNull();
        assertThat(node.getChildren()).isNull();
    }

    @Test
    void readsTheElementsOfASequenceAndASetInTheirOrder() throws Exception {
        // given
        var setThenEmptySequence = createSequence(new DERSet(new ASN1Integer(1)), new DERSequence());

        // when
        Asn1NodeDto node = read(setThenEmptySequence);

        // then
        assertThat(node.getType()).isEqualTo("SEQUENCE");
        assertThat(node.getChildren()).extracting(Asn1NodeDto::getType).containsExactly("SET", "SEQUENCE");
        assertThat(node.getChildren().get(0).getChildren()).extracting(Asn1NodeDto::getValue).containsExactly("1");
        assertThat(node.getChildren().get(1).getChildren()).isEmpty();
    }

    @Test
    void namesAnObjectIdentifier_whenItIsKnown() throws Exception {
        // given
        var known = "2.5.29.17";

        // when
        Asn1NodeDto node = read(new ASN1ObjectIdentifier(known));

        // then
        assertThat(node.getValue()).isEqualTo(known);
        assertThat(node.getName()).isEqualTo("Subject Alternative Name");
    }

    @Test
    void leavesAnObjectIdentifierWithoutName_whenItIsUnknown() throws Exception {
        // given
        var unknown = "1.2.3.4.5.999";

        // when
        Asn1NodeDto node = read(new ASN1ObjectIdentifier(unknown));

        // then
        assertThat(node.getValue()).isEqualTo(unknown);
        assertThat(node.getName()).isNull();
    }

    @ParameterizedTest
    @MethodSource("numbersLongerThan64Bits")
    void readsANumberAsBytes_whenItIsLongerThan64Bits(ASN1Encodable number, String hex) throws Exception {
        // given — a number longer than 64 bits

        // when
        Asn1NodeDto node = read(number);

        // then
        assertThat(node.getHex()).isEqualTo(hex);
        assertThat(node.getValue()).isNull();
    }

    @Test
    void readsAShortBitStringAsItsBits() throws Exception {
        // given
        var firstAndThirdBit = new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment);

        // when
        Asn1NodeDto node = read(firstAndThirdBit);

        // then
        assertThat(node.getType()).isEqualTo("BIT STRING");
        assertThat(node.getValue()).isEqualTo("101");
        assertThat(node.getHex()).isEqualTo("a0");
    }

    @Test
    void readsAnElementOfAnUnknownTypeAsItsEncoding() throws Exception {
        // given
        var unknownType = new DERGraphicString("ab".getBytes());

        // when
        Asn1NodeDto node = read(unknownType);

        // then
        assertThat(node.getType()).isEqualTo("OTHER");
        assertThat(node.getHex()).isEqualTo("19026162");
    }

    // ── Tags ─────────────────────────────────────────────────────────────────

    @ParameterizedTest
    @MethodSource("tagsAroundElements")
    void showsWhatATagHolds(DERTaggedObject tagged, String type, List<String> values) throws Exception {
        // given — a tag around one element or around the elements of a sequence

        // when
        Asn1NodeDto node = read(tagged);

        // then
        assertThat(node.getType()).isEqualTo(type);
        assertThat(node.getChildren()).extracting(Asn1NodeDto::getValue).containsExactlyElementsOf(values);
    }

    @ParameterizedTest
    @MethodSource("implicitlyTaggedValues")
    void readsAnImplicitlyTaggedValueAsBytes(ASN1Encodable element, String hex, String printable) throws Exception {
        // given
        var tagged = new DERTaggedObject(false, 2, element);

        // when
        Asn1NodeDto node = read(tagged);

        // then
        assertThat(node.getHex()).isEqualTo(hex);
        assertThat(node.getValue()).isEqualTo(printable);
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
    void readsTheSequenceEncodedInABitString() throws Exception {
        // given
        byte[] rsaKey = createSequence(new ASN1Integer(65537)).getEncoded();

        // when
        Asn1NodeDto node = read(new DERBitString(rsaKey));

        // then
        assertThat(node.getChildren()).extracting(Asn1NodeDto::getType).containsExactly("SEQUENCE");
    }

    @Test
    void leavesABitStringAsBytes_whenItHoldsAnEcPoint() throws Exception {
        // given — an EC point can start like an octet string
        byte[] point = new byte[65];
        point[0] = 4;
        point[1] = 63;

        // when
        Asn1NodeDto node = read(new DERBitString(point));

        // then
        assertThat(node.getHex()).isEqualTo(HexFormat.of().formatHex(point));
        assertThat(node.getChildren()).isNull();
    }

    @Test
    void leavesABitStringAsBytes_whenItHasUnusedBits() throws Exception {
        // given — unused bits belong to no structure
        var sequenceWithUnusedBit = new DERBitString(createSequence(new ASN1Integer(65536)).getEncoded(), 1);

        // when
        Asn1NodeDto node = read(sequenceWithUnusedBit);

        // then
        assertThat(node.getChildren()).isNull();
    }

    @Test
    void stopsReadingStructuresEncodedInEachOther() throws Exception {
        // given
        ASN1Encodable element = new ASN1Integer(1);
        for (int level = 0; level < 10; level++) {
            element = createSequence(new DEROctetString(element.toASN1Primitive().getEncoded()));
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
    void refusesAStructure_whenItHasTooManyElements() {
        // given
        var tooMany = createSequenceOfTooManyElements();

        // when
        ThrowingCallable read = () -> read(tooMany);

        // then
        assertThatThrownBy(read).isInstanceOf(IOException.class).hasMessageContaining("10000 elements");
    }

    @Test
    void leavesAnEncodedStructureAsBytes_whenItHasTooManyElements() throws Exception {
        // given
        var holder = createSequence(new DEROctetString(createSequenceOfTooManyElements().getEncoded()),
                new ASN1Integer(1));

        // when
        Asn1NodeDto node = read(holder);

        // then
        assertThat(node.getChildren()).extracting(Asn1NodeDto::getType).containsExactly("OCTET STRING", "INTEGER");
        assertThat(node.getChildren().getFirst().getChildren()).isNull();
    }

    @Test
    void readsAStructure_whenItIsNestedToTheLimit() throws Exception {
        // given
        byte[] atTheLimit = nestSequences(32);

        // when
        Asn1NodeDto node = Asn1StructureReader.read(atTheLimit);

        // then
        assertThat(node.getType()).isEqualTo("SEQUENCE");
    }

    @ParameterizedTest
    @ValueSource(ints = {33, 9_000})
    void refusesAStructure_whenItIsNestedTooDeeply(int depth) {
        // given
        byte[] tooDeep = nestSequences(depth);

        // when
        ThrowingCallable read = () -> Asn1StructureReader.read(tooDeep);

        // then
        assertThatThrownBy(read).isInstanceOf(IOException.class).hasMessageContaining("nested deeper than 32");
    }

    @ParameterizedTest
    @ValueSource(ints = {33, 9_000})
    void leavesAnEncodedStructureAsBytes_whenItIsNestedTooDeeply(int depth) throws Exception {
        // given
        byte[] tooDeep = nestSequences(depth);

        // when
        Asn1NodeDto node = read(new DEROctetString(tooDeep));

        // then
        assertThat(node.getHex()).isEqualTo(HexFormat.of().formatHex(tooDeep));
        assertThat(node.getChildren()).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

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

    private static Stream<Arguments> numbersLongerThan64Bits() {
        BigInteger value = new BigInteger("ff00112233445566", 16);
        return Stream
                .of(Arguments.of(named("INTEGER", new ASN1Integer(value)), "00ff00112233445566"),
                        Arguments.of(named("ENUMERATED", new ASN1Enumerated(value)), "00ff00112233445566"));
    }

    private static Stream<Arguments> tagsAroundElements() {
        ASN1Integer one = new ASN1Integer(1);
        return Stream
                .of(Arguments.of(named("explicit", new DERTaggedObject(true, 0, one)), "[0]", List.of("1")),
                        Arguments
                                .of(named("implicit sequence", new DERTaggedObject(false, 3, createSequence(one, one))),
                                        "[3]", List.of("1", "1")),
                        Arguments
                                .of(named("application", new DERTaggedObject(true, BERTags.APPLICATION, 1, one)),
                                        "[APPLICATION 1]", List.of("1")),
                        Arguments
                                .of(named("private", new DERTaggedObject(true, BERTags.PRIVATE, 2, one)), "[PRIVATE 2]",
                                        List.of("1")));
    }

    private static Stream<Arguments> implicitlyTaggedValues() {
        return Stream
                .of(Arguments
                        .of(named("printable", new DERIA5String("example.com")), "6578616d706c652e636f6d",
                                "example.com"),
                        Arguments.of(named("binary", new DEROctetString(new byte[]{127, 0, 0, 1})), "7f000001", null),
                        Arguments.of(named("empty", DERNull.INSTANCE), "", null));
    }

    private static DERSequence createSequenceOfTooManyElements() {
        ASN1Encodable[] elements = new ASN1Encodable[10_000];
        Arrays.fill(elements, DERNull.INSTANCE);
        return createSequence(elements);
    }

    private static Asn1NodeDto read(ASN1Encodable element) throws IOException {
        return Asn1StructureReader.read(element.toASN1Primitive().getEncoded());
    }

    private static DERSequence createSequence(ASN1Encodable... elements) {
        return new DERSequence(elements);
    }

    /** Sequences of definite length, each in the one before; their content is parsed only when it is read. */
    private static byte[] nestSequences(int depth) {
        byte[] encoded = new byte[0];
        for (int level = 0; level < depth; level++) {
            encoded = createSequence(encoded);
        }
        return encoded;
    }

    private static byte[] createSequence(byte[] content) {
        return ByteBuffer
                .allocate(content.length + 4)
                .put((byte) 0x30)
                .put((byte) 0x82)
                .putShort((short) content.length)
                .put(content)
                .array();
    }
}
