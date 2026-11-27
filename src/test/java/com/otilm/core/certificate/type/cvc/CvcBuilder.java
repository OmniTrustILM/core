package com.otilm.core.certificate.type.cvc;

import java.io.ByteArrayOutputStream;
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
