package com.otilm.core.certificate.type;

import com.otilm.api.model.core.certificate.Asn1NodeDto;
import com.otilm.core.key.normalization.KeyNormalizer;
import com.otilm.core.key.normalization.NestingDepth;
import com.otilm.core.oid.OidNames;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.asn1.ASN1BMPString;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Null;
import org.bouncycastle.asn1.ASN1NumericString;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1T61String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.ASN1UniversalString;
import org.bouncycastle.asn1.ASN1VisibleString;
import org.bouncycastle.asn1.BERTags;

/** Reads DER into the elements it consists of, with the names of the object identifiers the platform knows. */
final class Asn1StructureReader {

    /** Each level repeats its content, so content nested on purpose must not multiply the answer. */
    private static final int MAX_ENCODED_LEVELS = 4;
    private static final int MAX_FLAGS = 32;
    /** Far more than a certificate has; content made of tiny elements must not grow into an answer nobody can open. */
    private static final int MAX_ELEMENTS = 10_000;

    private int elements;

    private Asn1StructureReader() {
    }

    /**
     * @throws IOException when the content is not one complete ASN.1 structure, is nested too deeply, or has too many
     * elements
     */
    static Asn1NodeDto read(byte[] der) throws IOException {
        return new Asn1StructureReader().node(parse(der), 0);
    }

    /** Parses content whose nesting is within the limit, since every level is read by a further call. */
    private static ASN1Primitive parse(byte[] der) throws IOException {
        if (!NestingDepth.within(der, KeyNormalizer.MAXIMUM_NESTING_DEPTH)) {
            throw new IOException(
                    "The structure is nested deeper than " + KeyNormalizer.MAXIMUM_NESTING_DEPTH + " levels");
        }
        return ASN1Primitive.fromByteArray(der);
    }

    private Asn1NodeDto node(ASN1Encodable element, int encodedLevel) throws IOException {
        if (++elements > MAX_ELEMENTS) {
            throw new IOException("The structure has more than " + MAX_ELEMENTS + " elements");
        }
        ASN1Primitive primitive = element.toASN1Primitive();
        return switch (primitive) {
            case ASN1Sequence sequence -> parent("SEQUENCE", sequence, encodedLevel);
            case ASN1Set set -> parent("SET", set, encodedLevel);
            case ASN1TaggedObject tagged -> tagged(tagged, encodedLevel);
            case ASN1ObjectIdentifier oid -> objectIdentifier(oid);
            case ASN1Integer integer -> number("INTEGER", integer.getValue());
            case ASN1Enumerated enumerated -> number("ENUMERATED", enumerated.getValue());
            case ASN1Boolean bool -> leaf("BOOLEAN", bool.isTrue() ? "TRUE" : "FALSE");
            case ASN1Null ignored -> leaf("NULL", null);
            case ASN1BitString bits -> bitString(bits, encodedLevel);
            case ASN1OctetString octets -> octetString(octets.getOctets(), encodedLevel);
            case ASN1UTCTime time -> leaf("UTCTime", time(() -> time.getAdjustedDate().toInstant()));
            case ASN1GeneralizedTime time -> leaf("GeneralizedTime", time(() -> time.getDate().toInstant()));
            case ASN1UTF8String text -> leaf("UTF8String", text.getString());
            case ASN1PrintableString text -> leaf("PrintableString", text.getString());
            case ASN1IA5String text -> leaf("IA5String", text.getString());
            case ASN1T61String text -> leaf("TeletexString", text.getString());
            case ASN1BMPString text -> leaf("BMPString", text.getString());
            case ASN1UniversalString text ->
                leaf("UniversalString", new String(text.getOctets(), Charset.forName("UTF-32BE")));
            case ASN1NumericString text -> leaf("NumericString", text.getString());
            case ASN1VisibleString text -> leaf("VisibleString", text.getString());
            default -> binary("OTHER", primitive.getEncoded());
        };
    }

    private Asn1NodeDto parent(String type, Iterable<ASN1Encodable> contents, int encodedLevel) throws IOException {
        Asn1NodeDto node = leaf(type, null);
        List<Asn1NodeDto> children = new ArrayList<>();
        for (ASN1Encodable element : contents) {
            children.add(node(element, encodedLevel));
        }
        node.setChildren(children);
        return node;
    }

    private Asn1NodeDto tagged(ASN1TaggedObject tagged, int encodedLevel) throws IOException {
        String type = switch (tagged.getTagClass()) {
            case BERTags.APPLICATION -> "[APPLICATION " + tagged.getTagNo() + "]";
            case BERTags.PRIVATE -> "[PRIVATE " + tagged.getTagNo() + "]";
            default -> "[" + tagged.getTagNo() + "]";
        };
        ASN1Primitive content = tagged.getBaseObject().toASN1Primitive();
        if (tagged.isExplicit()) {
            return parent(type, List.of(content), encodedLevel);
        }
        if (content instanceof ASN1Sequence sequence) {
            return parent(type, sequence, encodedLevel);
        }
        // An implicit tag hides the type, so the content is known only as bytes.
        byte[] bytes = ASN1OctetString.getInstance(content).getOctets();
        Asn1NodeDto node = binary(type, bytes);
        if (isPrintable(bytes)) {
            node.setValue(new String(bytes, StandardCharsets.US_ASCII));
        }
        return node;
    }

    private static Asn1NodeDto objectIdentifier(ASN1ObjectIdentifier oid) {
        Asn1NodeDto node = leaf("OBJECT IDENTIFIER", oid.getId());
        node.setName(OidNames.find(oid.getId()).orElse(null));
        return node;
    }

    private static Asn1NodeDto number(String type, BigInteger value) {
        return value.bitLength() < Long.SIZE ? leaf(type, value.toString()) : binary(type, value.toByteArray());
    }

    private Asn1NodeDto bitString(ASN1BitString bits, int encodedLevel) {
        byte[] bytes = bits.getBytes();
        Asn1NodeDto node = binary("BIT STRING", bytes);
        int length = bytes.length * Byte.SIZE - bits.getPadBits();
        if (length <= MAX_FLAGS) {
            node.setValue(flags(bytes, length));
        } else if (bits.getPadBits() == 0) {
            // Only a sequence: the random bytes of a key or a signature can look like a shorter element.
            addEncoded(node, bytes, encodedLevel, false);
        }
        return node;
    }

    private Asn1NodeDto octetString(byte[] bytes, int encodedLevel) {
        Asn1NodeDto node = binary("OCTET STRING", bytes);
        // The value of an extension can be any element; what is inside it is taken for one only when it is a sequence.
        addEncoded(node, bytes, encodedLevel, encodedLevel == 0);
        return node;
    }

    /** Adds the structure encoded in a string; nothing when the string holds plain bytes. */
    private void addEncoded(Asn1NodeDto node, byte[] bytes, int encodedLevel, boolean anyElement) {
        if (encodedLevel == MAX_ENCODED_LEVELS) {
            return;
        }
        int before = elements;
        try {
            ASN1Primitive content = parse(bytes);
            if (anyElement || content instanceof ASN1Sequence) {
                node.setChildren(List.of(node(content, encodedLevel + 1)));
            }
        } catch (IOException | RuntimeException e) {
            // plain bytes, nested too deeply or too many elements; the node already shows the bytes
            elements = before;
        }
    }

    private static String flags(byte[] bytes, int length) {
        StringBuilder flags = new StringBuilder(length);
        for (int bit = 0; bit < length; bit++) {
            flags.append((bytes[bit / Byte.SIZE] >> (Byte.SIZE - 1 - bit % Byte.SIZE)) & 1);
        }
        return flags.toString();
    }

    private static boolean isPrintable(byte[] bytes) {
        for (byte each : bytes) {
            if (each < ' ' || each > '~') {
                return false;
            }
        }
        return bytes.length > 0;
    }

    /** The time as ISO 8601 in UTC. */
    private static String time(ParsedTime parsed) throws IOException {
        try {
            return parsed.get().toString();
        } catch (ParseException e) {
            throw new IOException("The time cannot be read", e);
        }
    }

    private static Asn1NodeDto binary(String type, byte[] bytes) {
        Asn1NodeDto node = leaf(type, null);
        node.setHex(HexFormat.of().formatHex(bytes));
        return node;
    }

    private static Asn1NodeDto leaf(String type, String value) {
        Asn1NodeDto node = new Asn1NodeDto();
        node.setType(type);
        node.setValue(value);
        return node;
    }

    @FunctionalInterface
    private interface ParsedTime {
        Instant get() throws ParseException;
    }
}
