package com.otilm.core.certificate.type.cvc;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * One BER-TLV object, the encoding BSI TR-03110 Part 3 uses for card verifiable certificates and requests.
 *
 * @param tag the tag as an integer of its one to three bytes
 * @param value the content
 * @param encoded the object as it was read, tag and length included
 */
record BerTlv(int tag, byte[] value, byte[] encoded) {

    private static final int MAX_TAG_BYTES = 3;
    private static final int MAX_LENGTH_BYTES = 3;

    /** Reads the objects that make up the data, which must consist of whole objects only. */
    static List<BerTlv> readAll(byte[] data) {
        List<BerTlv> objects = new ArrayList<>();
        int position = 0;
        while (position < data.length) {
            Tag tag = readTag(data, position);
            Length length = readLength(data, tag.end());
            int end = length.end() + length.value();
            if (length.value() > data.length - length.end()) {
                throw new CvcFormatException("The certificate is truncated");
            }
            objects
                    .add(new BerTlv(tag.value(), Arrays.copyOfRange(data, length.end(), end),
                            Arrays.copyOfRange(data, position, end)));
            position = end;
        }
        return objects;
    }

    private static Tag readTag(byte[] data, int start) {
        int position = start;
        int tag = data[position++] & 0xFF;
        if ((tag & 0x1F) != 0x1F) {
            return new Tag(tag, position);
        }
        int tagBytes = 1;
        int next;
        do {
            if (position >= data.length || ++tagBytes > MAX_TAG_BYTES) {
                throw new CvcFormatException("A tag of the certificate is malformed");
            }
            next = data[position++] & 0xFF;
            tag = (tag << 8) | next;
        } while ((next & 0x80) != 0);
        return new Tag(tag, position);
    }

    private static Length readLength(byte[] data, int start) {
        if (start >= data.length) {
            throw new CvcFormatException("The certificate is truncated");
        }
        int position = start;
        int lengthByte = data[position++] & 0xFF;
        if (lengthByte < 0x80) {
            return new Length(lengthByte, position);
        }
        int lengthBytes = lengthByte & 0x7F;
        if (lengthBytes == 0 || lengthBytes > MAX_LENGTH_BYTES || position + lengthBytes > data.length) {
            throw new CvcFormatException("A length of the certificate is malformed");
        }
        int length = 0;
        for (int i = 0; i < lengthBytes; i++) {
            length = (length << 8) | (data[position++] & 0xFF);
        }
        return new Length(length, position);
    }

    private record Tag(int value, int end) {
    }

    private record Length(int value, int end) {
    }

    /** Reads data that is exactly one object. */
    static BerTlv readSingle(byte[] data) {
        List<BerTlv> objects = readAll(data);
        if (objects.size() != 1) {
            throw new CvcFormatException("The content is not one object");
        }
        return objects.getFirst();
    }

    List<BerTlv> children() {
        return readAll(value);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof BerTlv(int otherTag, byte[] otherValue, byte[] otherEncoded) && tag == otherTag
                && Arrays.equals(value, otherValue) && Arrays.equals(encoded, otherEncoded);
    }

    @Override
    public int hashCode() {
        return Objects.hash(tag, Arrays.hashCode(value), Arrays.hashCode(encoded));
    }

    @Override
    public String toString() {
        return "BerTlv[tag=" + Integer.toHexString(tag) + ", value=" + value.length + " bytes]";
    }
}
