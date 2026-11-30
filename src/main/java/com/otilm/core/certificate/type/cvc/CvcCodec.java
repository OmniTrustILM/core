package com.otilm.core.certificate.type.cvc;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.util.List;
import java.util.Locale;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/** Reads card verifiable certificates and requests per BSI TR-03110 Part 3, appendix D. */
public final class CvcCodec {

    /** What content is, judged by its structure. */
    public enum Kind {
        NONE,
        CERTIFICATE,
        REQUEST,
        INVALID
    }

    static final String EC_KEY_OID_PREFIX = "0.4.0.127.0.7.2.2.2.2.";
    private static final String RSA_KEY_OID_PREFIX = "0.4.0.127.0.7.2.2.2.1.";

    private static final int TAG_CERTIFICATE = 0x7F21;
    private static final int TAG_AUTHENTICATED_REQUEST = 0x67;
    private static final int TAG_BODY = 0x7F4E;
    private static final int TAG_PROFILE_IDENTIFIER = 0x5F29;
    private static final int TAG_AUTHORITY_REFERENCE = 0x42;
    private static final int TAG_PUBLIC_KEY = 0x7F49;
    private static final int TAG_HOLDER_REFERENCE = 0x5F20;
    private static final int TAG_HOLDER_AUTHORIZATION = 0x7F4C;
    private static final int TAG_EFFECTIVE_DATE = 0x5F25;
    private static final int TAG_EXPIRATION_DATE = 0x5F24;
    private static final int TAG_EXTENSIONS = 0x65;
    private static final int TAG_SIGNATURE = 0x5F37;
    private static final int TAG_OBJECT_IDENTIFIER = 0x06;
    private static final int TAG_RELATIVE_AUTHORIZATION = 0x53;

    private static final byte PROFILE_VERSION_1 = 0;
    private static final int MIN_REFERENCE_LENGTH = 8;
    private static final int MAX_REFERENCE_LENGTH = 16;
    private static final int MAX_AUTHORIZATION_BYTES = 5;
    private static final int ROLE_MASK = 0xC0;

    private CvcCodec() {
    }

    /** Judges the content by its structure; content that starts like a CVC and is not well-formed is invalid. */
    public static Kind kindOf(byte[] content) {
        if (!startsLikeCvc(content)) {
            return Kind.NONE;
        }
        try {
            parseCertificate(content);
            return Kind.CERTIFICATE;
        } catch (CvcFormatException notACertificate) {
            try {
                parseRequest(content);
                return Kind.REQUEST;
            } catch (CvcFormatException notARequest) {
                return Kind.INVALID;
            }
        }
    }

    public static CvcCertificate parseCertificate(byte[] content) {
        BerTlv certificate = BerTlv.readSingle(content);
        if (certificate.tag() != TAG_CERTIFICATE) {
            throw new CvcFormatException("The content is not a card verifiable certificate");
        }
        List<BerTlv> parts = certificate.children();
        if (parts.size() != 2 || parts.get(0).tag() != TAG_BODY || parts.get(1).tag() != TAG_SIGNATURE) {
            throw new CvcFormatException("A certificate holds a body and a signature");
        }
        CvcBody body = parseBody(parts.get(0), true);
        return new CvcCertificate(body, parts.get(1).value(), content);
    }

    public static CvcRequest parseRequest(byte[] content) {
        BerTlv top = BerTlv.readSingle(content);
        if (top.tag() == TAG_CERTIFICATE) {
            CvcRequest plain = parseInnerRequest(top);
            return new CvcRequest(plain.body(), plain.innerSignature(), plain.innerEncoded(), null, null, null,
                    content);
        }
        if (top.tag() != TAG_AUTHENTICATED_REQUEST) {
            throw new CvcFormatException("The content is not a card verifiable certificate request");
        }
        List<BerTlv> parts = top.children();
        if (parts.size() != 3 || parts.get(0).tag() != TAG_CERTIFICATE || parts.get(1).tag() != TAG_AUTHORITY_REFERENCE
                || parts.get(2).tag() != TAG_SIGNATURE) {
            throw new CvcFormatException(
                    "An authenticated request holds a request, an authority reference and a " + "signature");
        }
        CvcRequest inner = parseInnerRequest(parts.get(0));
        return new CvcRequest(inner.body(), inner.innerSignature(), inner.innerEncoded(),
                reference(parts.get(1).value()), parts.get(1).encoded(), parts.get(2).value(), content);
    }

    private static boolean startsLikeCvc(byte[] content) {
        if (content == null || content.length < 2) {
            return false;
        }
        int first = content[0] & 0xFF;
        if (first == 0x7F) {
            return (content[1] & 0xFF) == 0x21;
        }
        return first == TAG_AUTHENTICATED_REQUEST && wrapsARequest(content);
    }

    /**
     * Whether the content is one object that starts with a request, which tells an authenticated request from other
     * data.
     */
    private static boolean wrapsARequest(byte[] content) {
        try {
            List<BerTlv> parts = BerTlv.readSingle(content).children();
            return !parts.isEmpty() && parts.getFirst().tag() == TAG_CERTIFICATE;
        } catch (CvcFormatException e) {
            return false;
        }
    }

    private static CvcRequest parseInnerRequest(BerTlv request) {
        List<BerTlv> parts = request.children();
        if (parts.size() != 2 || parts.get(0).tag() != TAG_BODY || parts.get(1).tag() != TAG_SIGNATURE) {
            throw new CvcFormatException("A request holds a body and a signature");
        }
        CvcBody body = parseBody(parts.get(0), false);
        return new CvcRequest(body, parts.get(1).value(), request.encoded(), null, null, null, request.encoded());
    }

    private static CvcBody parseBody(BerTlv bodyObject, boolean certificate) {
        List<BerTlv> fields = bodyObject.children();
        int index = 0;
        requireTag(fields, index, TAG_PROFILE_IDENTIFIER, "the profile identifier");
        byte[] profile = fields.get(index++).value();
        if (profile.length != 1 || profile[0] != PROFILE_VERSION_1) {
            throw new CvcFormatException("The certificate profile is not the supported version 1");
        }
        String authorityReference = null;
        if (index < fields.size() && fields.get(index).tag() == TAG_AUTHORITY_REFERENCE) {
            authorityReference = reference(fields.get(index++).value());
        }
        if (certificate && authorityReference == null) {
            throw new CvcFormatException("A certificate names its authority, this one has no authority reference");
        }
        requireTag(fields, index, TAG_PUBLIC_KEY, "the public key");
        CvcPublicKey publicKey = parsePublicKey(fields.get(index++));
        requireTag(fields, index, TAG_HOLDER_REFERENCE, "the holder reference");
        String holderReference = reference(fields.get(index++).value());
        if (!certificate) {
            if (index < fields.size() && fields.get(index).tag() == TAG_EXTENSIONS) {
                index++;
            }
            if (index != fields.size()) {
                throw new CvcFormatException("A request holds no authorization or dates");
            }
            return new CvcBody(authorityReference, publicKey, holderReference, null, null, null, bodyObject.encoded());
        }
        requireTag(fields, index, TAG_HOLDER_AUTHORIZATION, "the holder authorization");
        CvcAuthorization authorization = parseAuthorization(fields.get(index++));
        requireTag(fields, index, TAG_EFFECTIVE_DATE, "the effective date");
        LocalDate effectiveDate = date(fields.get(index++).value());
        requireTag(fields, index, TAG_EXPIRATION_DATE, "the expiration date");
        LocalDate expirationDate = date(fields.get(index++).value());
        if (index < fields.size() && fields.get(index).tag() == TAG_EXTENSIONS) {
            index++;
        }
        if (index != fields.size()) {
            throw new CvcFormatException("The certificate body holds an unexpected object");
        }
        if (expirationDate.isBefore(effectiveDate)) {
            throw new CvcFormatException("The certificate expires before it is effective");
        }
        return new CvcBody(authorityReference, publicKey, holderReference, authorization, effectiveDate, expirationDate,
                bodyObject.encoded());
    }

    private static void requireTag(List<BerTlv> fields, int index, int tag, String what) {
        if (index >= fields.size() || fields.get(index).tag() != tag) {
            throw new CvcFormatException("The certificate body lacks " + what + " where it is expected");
        }
    }

    private static CvcPublicKey parsePublicKey(BerTlv keyObject) {
        List<BerTlv> fields = keyObject.children();
        if (fields.isEmpty() || fields.getFirst().tag() != TAG_OBJECT_IDENTIFIER) {
            throw new CvcFormatException("The public key lacks its object identifier");
        }
        String oid = ASN1ObjectIdentifier.getInstance(fields.getFirst().encoded()).getId();
        if (oid.startsWith(RSA_KEY_OID_PREFIX)) {
            throw new CvcFormatException("RSA public keys are not supported, only elliptic curve keys are");
        }
        if (!oid.startsWith(EC_KEY_OID_PREFIX)) {
            throw new CvcFormatException("The public key algorithm " + oid + " is not supported");
        }
        BigInteger[] numbers = new BigInteger[8];
        byte[] basePoint = null;
        byte[] point = null;
        for (BerTlv field : fields.subList(1, fields.size())) {
            int slot = field.tag() - 0x80;
            if (slot < 1 || slot > 7 || isRepeated(field.tag(), slot, numbers, basePoint, point)) {
                throw new CvcFormatException("The public key holds an unexpected object");
            }
            switch (field.tag()) {
                case 0x84 -> basePoint = field.value();
                case 0x86 -> point = field.value();
                default -> numbers[slot] = new BigInteger(1, field.value());
            }
        }
        if (point == null || point.length < 3 || point[0] != 0x04) {
            throw new CvcFormatException("The public key lacks an uncompressed public point");
        }
        boolean someParameters = numbers[1] != null || numbers[2] != null || numbers[3] != null || basePoint != null
                || numbers[5] != null || numbers[7] != null;
        boolean allParameters = numbers[1] != null && numbers[2] != null && numbers[3] != null && basePoint != null
                && numbers[5] != null && numbers[7] != null;
        if (someParameters && !allParameters) {
            throw new CvcFormatException("The public key holds some of the domain parameters but not all");
        }
        CvcDomainParameters parameters = allParameters
                ? new CvcDomainParameters(numbers[1], numbers[2], numbers[3], basePoint, numbers[5], numbers[7])
                : null;
        return new CvcPublicKey(oid, point, parameters);
    }

    /** Whether the object of the public key template was read before: each of them occurs once. */
    private static boolean isRepeated(int tag, int slot, BigInteger[] numbers, byte[] basePoint, byte[] point) {
        return switch (tag) {
            case 0x84 -> basePoint != null;
            case 0x86 -> point != null;
            default -> numbers[slot] != null;
        };
    }

    private static CvcAuthorization parseAuthorization(BerTlv authorizationObject) {
        List<BerTlv> fields = authorizationObject.children();
        if (fields.size() != 2 || fields.get(0).tag() != TAG_OBJECT_IDENTIFIER
                || fields.get(1).tag() != TAG_RELATIVE_AUTHORIZATION) {
            throw new CvcFormatException("The holder authorization holds a terminal type and an authorization");
        }
        byte[] rights = fields.get(1).value();
        if (rights.length < 1 || rights.length > MAX_AUTHORIZATION_BYTES) {
            throw new CvcFormatException("The relative authorization has an unsupported length");
        }
        String terminalType = ASN1ObjectIdentifier.getInstance(fields.get(0).encoded()).getId();
        String role = switch (rights[0] & ROLE_MASK) {
            case 0xC0 -> "cvca";
            case 0x80 -> "dv-domestic";
            case 0x40 -> "dv-foreign";
            default -> "terminal";
        };
        StringBuilder accessRights = new StringBuilder();
        for (int i = 0; i < rights.length; i++) {
            int value = i == 0 ? rights[i] & ~ROLE_MASK & 0xFF : rights[i] & 0xFF;
            accessRights.append(String.format(Locale.ROOT, "%02x", value));
        }
        return new CvcAuthorization(terminalType, role, accessRights.toString());
    }

    private static LocalDate date(byte[] digits) {
        if (digits.length != 6) {
            throw new CvcFormatException("A date of the certificate has an unsupported length");
        }
        int[] parts = new int[6];
        for (int i = 0; i < 6; i++) {
            if (digits[i] < 0 || digits[i] > 9) {
                throw new CvcFormatException("A date of the certificate holds a character that is not a digit");
            }
            parts[i] = digits[i];
        }
        try {
            return LocalDate.of(2000 + parts[0] * 10 + parts[1], parts[2] * 10 + parts[3], parts[4] * 10 + parts[5]);
        } catch (DateTimeException e) {
            throw new CvcFormatException("A date of the certificate is not a calendar date");
        }
    }

    /** A printable character of ISO/IEC 8859-1, the character set of the parts of a reference (A.7.1). */
    private static boolean isPrintableLatin1(int character) {
        return (character >= 0x20 && character < 0x7F) || character >= 0xA0;
    }

    private static String reference(byte[] value) {
        String reference = new String(value, StandardCharsets.ISO_8859_1);
        if (value.length < MIN_REFERENCE_LENGTH || value.length > MAX_REFERENCE_LENGTH
                || !reference.chars().allMatch(CvcCodec::isPrintableLatin1)) {
            throw new CvcFormatException("A reference of the certificate is not well-formed");
        }
        return reference;
    }
}
