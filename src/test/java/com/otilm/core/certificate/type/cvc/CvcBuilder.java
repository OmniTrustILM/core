package com.otilm.core.certificate.type.cvc;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Composes certificates and requests from parts of the samples, for structures no sample has. Signatures are dummies.
 */
public final class CvcBuilder {

    private CvcBuilder() {
    }

    public static byte[] tlv(int tag, byte[]... values) {
        ByteArrayOutputStream value = new ByteArrayOutputStream();
        for (byte[] part : values) {
            value.writeBytes(part);
        }
        byte[] content = value.toByteArray();
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        if (tag > 0xFF) {
            encoded.write(tag >> 8);
        }
        encoded.write(tag & 0xFF);
        if (content.length < 0x80) {
            encoded.write(content.length);
        } else {
            encoded.write(0x82);
            encoded.write(content.length >> 8);
            encoded.write(content.length & 0xFF);
        }
        encoded.writeBytes(content);
        return encoded.toByteArray();
    }

    /** The public key object of the sample certificate, as it is encoded there. */
    public static byte[] keyOf(String sample) {
        return field(sample, 0x7F49);
    }

    /** A certificate that has the body fields of the sample, the key replaced where one is given. */
    public static byte[] certificateWithKey(String sample, byte[] key) {
        CvcCertificate certificate = CvcFixtures.certificate(sample);
        List<BerTlv> fields = BerTlv.readSingle(certificate.body().encoded()).children();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (BerTlv field : fields) {
            body.writeBytes(field.tag() == 0x7F49 ? key : field.encoded());
        }
        return tlv(0x7F21, tlv(0x7F4E, body.toByteArray()), tlv(0x5F37, certificate.signature()));
    }

    /** A request that has the body fields of the sample request, the key replaced where one is given. */
    public static byte[] requestWithKey(String sample, byte[] key) {
        CvcRequest request = CvcFixtures.request(sample);
        List<BerTlv> fields = BerTlv.readSingle(request.body().encoded()).children();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (BerTlv field : fields) {
            body.writeBytes(field.tag() == 0x7F49 ? key : field.encoded());
        }
        return tlv(0x7F21, tlv(0x7F4E, body.toByteArray()), tlv(0x5F37, request.innerSignature()));
    }

    /** A certificate that has the body fields of the sample, except the ones with the given tag. */
    public static byte[] certificateWithout(String sample, int tag) {
        CvcCertificate certificate = CvcFixtures.certificate(sample);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(certificate.body().encoded()).children()) {
            if (field.tag() != tag) {
                body.writeBytes(field.encoded());
            }
        }
        return tlv(0x7F21, tlv(0x7F4E, body.toByteArray()), tlv(0x5F37, certificate.signature()));
    }

    /** A request that has the body fields of the sample request, with the holder reference replaced. */
    public static byte[] requestWithHolder(String sample, String holder) {
        CvcRequest request = CvcFixtures.request(sample);
        byte[] replacement = tlv(0x5F20, holder.getBytes(StandardCharsets.ISO_8859_1));
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(request.body().encoded()).children()) {
            body.writeBytes(field.tag() == 0x5F20 ? replacement : field.encoded());
        }
        return tlv(0x7F21, tlv(0x7F4E, body.toByteArray()), tlv(0x5F37, request.innerSignature()));
    }

    /** A request that has the body fields of the sample request, followed by an extensions object. */
    public static byte[] requestWithExtensions(String sample) {
        CvcRequest request = CvcFixtures.request(sample);
        byte[] extensions = tlv(0x65, tlv(0x73, tlv(0x06, new byte[]{0x2A, 0x03}), tlv(0x80, new byte[]{0x01})));
        byte[] fields = BerTlv.readSingle(request.body().encoded()).value();
        byte[] body = Arrays.copyOf(fields, fields.length + extensions.length);
        System.arraycopy(extensions, 0, body, fields.length, extensions.length);
        return tlv(0x7F21, tlv(0x7F4E, body), tlv(0x5F37, request.innerSignature()));
    }

    private static byte[] field(String sample, int tag) {
        CvcCertificate certificate = CvcFixtures.certificate(sample);
        return BerTlv
                .readSingle(certificate.body().encoded())
                .children()
                .stream()
                .filter(f -> f.tag() == tag)
                .findFirst()
                .orElseThrow()
                .encoded();
    }
}
