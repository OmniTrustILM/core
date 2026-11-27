package com.otilm.core.certificate.type.cvc;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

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
            int start = position;
            int tag = data[position++] & 0xFF;
            if ((tag & 0x1F) == 0x1F) {
                int next;
                int tagBytes = 1;
                do {
                    if (position >= data.length || ++tagBytes > MAX_TAG_BYTES) {
                        throw new CvcFormatException("A tag of the certificate is malformed");
                    }
                    next = data[position++] & 0xFF;
                    tag = (tag << 8) | next;
                } while ((next & 0x80) != 0);
            }
            if (position >= data.length) {
                throw new CvcFormatException("The certificate is truncated");
            }
            int lengthByte = data[position++] & 0xFF;
            int length = lengthByte;
            if (lengthByte >= 0x80) {
                int lengthBytes = lengthByte & 0x7F;
                if (lengthBytes == 0 || lengthBytes > MAX_LENGTH_BYTES || position + lengthBytes > data.length) {
                    throw new CvcFormatException("A length of the certificate is malformed");
                }
                length = 0;
                for (int i = 0; i < lengthBytes; i++) {
                    length = (length << 8) | (data[position++] & 0xFF);
                }
            }
            if (length > data.length - position) {
                throw new CvcFormatException("The certificate is truncated");
            }
            objects
                    .add(new BerTlv(tag, Arrays.copyOfRange(data, position, position + length),
                            Arrays.copyOfRange(data, start, position + length)));
            position += length;
        }
        return objects;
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
}
