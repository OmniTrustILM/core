package com.otilm.core.util;

import com.otilm.core.certificate.type.cvc.BerTlv;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcRequest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Certificates and requests composed from parts of the samples, for structures no sample has. Signatures are dummies.
 */
public final class CvcMutatedFixtures {

    private CvcMutatedFixtures() {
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
        } else if (content.length < 0x100) {
            encoded.write(0x81);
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

    /** The sample certificate with one bit of its signature flipped, so the signature no longer verifies. */
    public static byte[] certificateWithDamagedSignature(String sample) {
        CvcCertificate certificate = CvcFixtures.certificate(sample);
        byte[] signature = certificate.signature().clone();
        signature[signature.length - 1] ^= 0x01;
        return tlv(0x7F21, certificate.body().encoded(), tlv(0x5F37, signature));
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

    /** A certificate that has the body fields of the sample, the value of the field with the given tag replaced. */
    public static byte[] certificateWithFieldValue(String sample, int tag, byte[] value) {
        CvcCertificate certificate = CvcFixtures.certificate(sample);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(certificate.body().encoded()).children()) {
            body.writeBytes(field.tag() == tag ? tlv(tag, value) : field.encoded());
        }
        return tlv(0x7F21, tlv(0x7F4E, body.toByteArray()), tlv(0x5F37, certificate.signature()));
    }

    /** The public key object of the sample certificate with its public point replaced by one that is on no curve. */
    public static byte[] keyWithPointOffTheCurve(String sample) {
        byte[] offTheCurve = new byte[65];
        Arrays.fill(offTheCurve, (byte) 1);
        offTheCurve[0] = 0x04;
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(keyOf(sample)).children()) {
            fields.writeBytes(field.tag() == 0x86 ? tlv(0x86, offTheCurve) : field.encoded());
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** The public key object of the sample certificate with one of its fields written twice. */
    public static byte[] keyWithRepeatedField(String sample, int tag) {
        BerTlv key = BerTlv.readSingle(keyOf(sample));
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : key.children()) {
            fields.writeBytes(field.encoded());
            if (field.tag() == tag) {
                fields.writeBytes(field.encoded());
            }
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** A CVCA certificate with a valid signature of its own key, which carries no domain parameters. */
    public static byte[] selfSignedCvcaWithoutParameters() {
        return selfSigned("SEXXXCVCA00001", (byte) 0xC3);
    }

    /** A certificate of a Document Verifier that is signed with its own key, which no authority issues. */
    public static byte[] selfSignedDocumentVerifier() {
        return selfSigned("SEXXXDV00001", (byte) 0x83);
    }

    private static byte[] selfSigned(String holderReference, byte authorization) {
        try {
            BouncyCastleProvider provider = new BouncyCastleProvider();
            KeyPair pair = newKeyPair(provider);
            byte[] body = certificateBody(holderReference, holderReference, pair, KEY_OID_SHA256, authorization);
            return tlv(0x7F21, body, tlv(0x5F37, sign("SHA256withPLAIN-ECDSA", provider, pair, body)));
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A Document Verifier whose key names SHA-384 and a terminal with a SHA-256 key that it signed with that hash. */
    public static SignedPair terminalSignedWithSha384DocumentVerifierKey() {
        try {
            BouncyCastleProvider provider = new BouncyCastleProvider();
            KeyPair verifierPair = newKeyPair(provider);
            byte[] verifierBody = certificateBody("SEXXXDV00001", "SEXXXDV00001", verifierPair, KEY_OID_SHA384,
                    (byte) 0x83);
            byte[] verifier = tlv(0x7F21, verifierBody,
                    tlv(0x5F37, sign("SHA384withPLAIN-ECDSA", provider, verifierPair, verifierBody)));
            byte[] terminalBody = certificateBody("SEXXXTERM0001", "SEXXXDV00001", newKeyPair(provider), KEY_OID_SHA256,
                    (byte) 0x01);
            byte[] terminal = tlv(0x7F21, terminalBody,
                    tlv(0x5F37, sign("SHA384withPLAIN-ECDSA", provider, verifierPair, terminalBody)));
            return new SignedPair(verifier, terminal);
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A certificate and the certificate that signed it. */
    public record SignedPair(byte[] issuer, byte[] certificate) {
    }

    private static final String KEY_OID_SHA256 = "0.4.0.127.0.7.2.2.2.2.3";
    private static final String KEY_OID_SHA384 = "0.4.0.127.0.7.2.2.2.2.4";

    private static KeyPair newKeyPair(BouncyCastleProvider provider) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", provider);
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static byte[] certificateBody(String holderReference, String authorityReference, KeyPair pair,
            String keyOidValue, byte authorization) throws IOException {
        ECPoint w = ((ECPublicKey) pair.getPublic()).getW();
        byte[] point = new byte[65];
        point[0] = 0x04;
        copyUnsigned(w.getAffineX(), point, 1);
        copyUnsigned(w.getAffineY(), point, 33);
        byte[] keyOid = new ASN1ObjectIdentifier(keyOidValue).getEncoded();
        byte[] terminalType = new ASN1ObjectIdentifier("0.4.0.127.0.7.3.1.2.1").getEncoded();
        return tlv(0x7F4E, tlv(0x5F29, new byte[]{0}),
                tlv(0x42, authorityReference.getBytes(StandardCharsets.ISO_8859_1)),
                tlv(0x7F49, keyOid, tlv(0x86, point)),
                tlv(0x5F20, holderReference.getBytes(StandardCharsets.ISO_8859_1)),
                tlv(0x7F4C, terminalType, tlv(0x53, new byte[]{authorization})),
                tlv(0x5F25, new byte[]{2, 6, 1, 0, 3, 0}), tlv(0x5F24, new byte[]{3, 6, 1, 0, 2, 7}));
    }

    private static byte[] sign(String algorithm, BouncyCastleProvider provider, KeyPair pair, byte[] body)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(algorithm, provider);
        signer.initSign(pair.getPrivate());
        signer.update(body);
        return signer.sign();
    }

    private static void copyUnsigned(BigInteger value, byte[] target, int offset) {
        byte[] bytes = value.toByteArray();
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, target, offset + 32 - length, length);
    }

    /** The public key object of the sample certificate with a field of the given tag and value written twice more. */
    public static byte[] keyWithTwoMoreOf(String sample, int tag, byte[] value) {
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(keyOf(sample)).children()) {
            fields.writeBytes(field.encoded());
        }
        fields.writeBytes(tlv(tag, value));
        fields.writeBytes(tlv(tag, value));
        return tlv(0x7F49, fields.toByteArray());
    }

    /** The public key object of the sample certificate without its field with the given tag. */
    public static byte[] keyWithoutField(String sample, int tag) {
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(keyOf(sample)).children()) {
            if (field.tag() != tag) {
                fields.writeBytes(field.encoded());
            }
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** The public key object of the sample certificate with only the fields of the given tags, in their order. */
    public static byte[] keyKeeping(String sample, int... tags) {
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(keyOf(sample)).children()) {
            if (field.tag() == 0x06 || Arrays.stream(tags).anyMatch(tag -> tag == field.tag())) {
                fields.writeBytes(field.encoded());
            }
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** The public key object of the sample certificate with the values of two of its fields exchanged. */
    public static byte[] keyWithExchanged(String sample, int tag, int otherTag) {
        List<BerTlv> children = BerTlv.readSingle(keyOf(sample)).children();
        byte[] first = children.stream().filter(f -> f.tag() == tag).findFirst().orElseThrow().value();
        byte[] second = children.stream().filter(f -> f.tag() == otherTag).findFirst().orElseThrow().value();
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : children) {
            if (field.tag() == tag) {
                fields.writeBytes(tlv(tag, second));
            } else if (field.tag() == otherTag) {
                fields.writeBytes(tlv(otherTag, first));
            } else {
                fields.writeBytes(field.encoded());
            }
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** The public key object of the sample certificate with the value of the field with the given tag replaced. */
    public static byte[] keyWithFieldValue(String sample, int tag, byte[] value) {
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(keyOf(sample)).children()) {
            fields.writeBytes(field.tag() == tag ? tlv(tag, value) : field.encoded());
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** The public key object of the sample certificate with another object identifier of its algorithm. */
    public static byte[] keyWithOid(String sample, String oid) {
        ByteArrayOutputStream fields = new ByteArrayOutputStream();
        for (BerTlv field : BerTlv.readSingle(keyOf(sample)).children()) {
            try {
                fields.writeBytes(field.tag() == 0x06 ? new ASN1ObjectIdentifier(oid).getEncoded() : field.encoded());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return tlv(0x7F49, fields.toByteArray());
    }

    /** A request that has the body fields of the sample request, followed by the given extensions object. */
    public static byte[] requestWithExtensions(String sample, byte[] extensions) {
        CvcRequest request = CvcFixtures.request(sample);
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
