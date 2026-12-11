package com.otilm.core.certificate.type.cvc;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

import static com.otilm.core.certificate.type.cvc.CvcAccessRights.AUTHENTICATION_TERMINAL;
import static com.otilm.core.certificate.type.cvc.CvcAccessRights.INSPECTION_SYSTEM;
import static com.otilm.core.certificate.type.cvc.CvcAccessRights.SIGNATURE_TERMINAL;

/** Reads card verifiable certificates and requests per BSI TR-03110 Part 3, appendix D. */
public final class CvcCodec {

    /** What content is, judged by its structure. */
    public enum Kind {
        NONE,
        CERTIFICATE,
        REQUEST,
        INVALID
    }

    private static final int TAG_CERTIFICATE = 0x7F21;
    public static final String ROLE_CVCA = "cvca";
    public static final String ROLE_DV_DOMESTIC = "dv-domestic";
    public static final String ROLE_DV_FOREIGN = "dv-foreign";
    public static final String ROLE_TERMINAL = "terminal";
    public static final List<String> ROLES = List.of(ROLE_CVCA, ROLE_DV_DOMESTIC, ROLE_DV_FOREIGN, ROLE_TERMINAL);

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
    private static final int COUNTRY_LENGTH = 2;
    private static final int SEQUENCE_LENGTH = 5;
    /** An extensions object holds a template per extension, and a template an identifier and its values. */
    private static final int MAX_EXTENSION_OBJECTS = 64;
    private static final int TAG_DISCRETIONARY_DATA = 0x73;
    private static final int TAG_RSA_MODULUS = 0x81;
    private static final int TAG_RSA_EXPONENT = 0x82;
    private static final int TAG_PRIME_MODULUS = 0x81;
    private static final int TAG_FIRST_COEFFICIENT = 0x82;
    private static final int TAG_SECOND_COEFFICIENT = 0x83;
    private static final int TAG_BASE_POINT = 0x84;
    private static final int TAG_ORDER = 0x85;
    private static final int TAG_PUBLIC_POINT = 0x86;
    private static final int TAG_COFACTOR = 0x87;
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
                requireWellFormedExtensions(fields.get(index++));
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
            requireWellFormedExtensions(fields.get(index++));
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
        String oid = objectIdentifier(fields.getFirst());
        if (CvcAlgorithms.of(oid).isEmpty()) {
            throw new CvcFormatException("The public key algorithm " + oid + " is not supported");
        }
        if (CvcAlgorithms.isRsaKey(oid)) {
            return parseRsaKey(oid, fields);
        }
        // the objects follow in the order of Table 31: the domain parameters, if any, the public point, the cofactor
        int index = 1;
        boolean explicitParameters = index < fields.size() && fields.get(index).tag() == TAG_PRIME_MODULUS;
        ECDomainParameters parameters = null;
        BigInteger cofactor = null;
        if (explicitParameters) {
            BigInteger prime = unsigned(parameterField(fields, index++, TAG_PRIME_MODULUS));
            BigInteger a = unsigned(parameterField(fields, index++, TAG_FIRST_COEFFICIENT));
            BigInteger b = unsigned(parameterField(fields, index++, TAG_SECOND_COEFFICIENT));
            byte[] basePoint = parameterField(fields, index++, TAG_BASE_POINT);
            BigInteger order = unsigned(parameterField(fields, index++, TAG_ORDER));
            if (index + 1 < fields.size() && fields.get(index + 1).tag() == TAG_COFACTOR) {
                cofactor = unsigned(fields.get(index + 1).value());
            }
            CvcCrypto.requireSupportedParameters(prime, a, b, basePoint, order, cofactor);
            parameters = domainParameters(prime, a, b, basePoint, order, cofactor);
        }
        if (index >= fields.size() || fields.get(index).tag() != TAG_PUBLIC_POINT) {
            throw new CvcFormatException("The public key lacks an uncompressed public point");
        }
        byte[] point = fields.get(index++).value();
        if (point.length < 3 || point[0] != 0x04) {
            throw new CvcFormatException("The public key lacks an uncompressed public point");
        }
        if (cofactor != null) {
            index++;
        }
        if (index != fields.size()) {
            throw new CvcFormatException("The public key holds an unexpected object");
        }
        return new CvcPublicKey(oid, point, parameters);
    }

    /**
     * The objects of an RSA key follow its identifier in the order of Table 29 (D.3.1): the composite modulus, the
     * exponent.
     */
    private static CvcPublicKey parseRsaKey(String oid, List<BerTlv> fields) {
        if (fields.size() != 3 || fields.get(1).tag() != TAG_RSA_MODULUS || fields.get(2).tag() != TAG_RSA_EXPONENT) {
            throw new CvcFormatException("An RSA public key holds its identifier, its modulus and its exponent");
        }
        byte[] modulus = fields.get(1).value();
        byte[] exponent = fields.get(2).value();
        CvcCrypto.requireUsableRsaKey(unsigned(modulus), unsigned(exponent));
        return CvcPublicKey.rsa(oid, modulus, exponent);
    }

    private static byte[] parameterField(List<BerTlv> fields, int index, int tag) {
        if (index >= fields.size() || fields.get(index).tag() != tag) {
            throw new CvcFormatException("The public key holds some of the domain parameters but not all, or not in "
                    + "the order of the format");
        }
        return fields.get(index).value();
    }

    private static BigInteger unsigned(byte[] value) {
        return new BigInteger(1, value);
    }

    /** The domain parameters of the key, which BouncyCastle checks: the base point must lie on the curve. */
    private static ECDomainParameters domainParameters(BigInteger prime, BigInteger a, BigInteger b, byte[] basePoint,
            BigInteger order, BigInteger cofactor) {
        try {
            ECCurve curve = new ECCurve.Fp(prime, a, b, order, cofactor);
            ECPoint generator = curve.decodePoint(basePoint);
            return cofactor == null
                    ? new ECDomainParameters(curve, generator, order)
                    : new ECDomainParameters(curve, generator, order, cofactor);
        } catch (IllegalArgumentException e) {
            throw new CvcFormatException("The domain parameters of the public key are not valid");
        }
    }

    /** An object identifier of a certificate, which BouncyCastle refuses with an unchecked exception when malformed. */
    private static String objectIdentifier(BerTlv field) {
        try {
            return ASN1ObjectIdentifier.getInstance(field.encoded()).getId();
        } catch (IllegalArgumentException e) {
            throw new CvcFormatException("An object identifier of the certificate is malformed");
        }
    }

    /**
     * The extensions of a certificate or request are discretionary data templates, each with an object identifier and
     * at least one context-specific object (C.3). Their values stay opaque.
     */
    private static void requireWellFormedExtensions(BerTlv extensions) {
        for (BerTlv template : extensions.childrenUpTo(MAX_EXTENSION_OBJECTS)) {
            List<BerTlv> parts = template.childrenUpTo(MAX_EXTENSION_OBJECTS);
            if (template.tag() != TAG_DISCRETIONARY_DATA || parts.size() < 2
                    || parts.getFirst().tag() != TAG_OBJECT_IDENTIFIER) {
                throw new CvcFormatException("The certificate extensions are not well-formed");
            }
            objectIdentifier(parts.getFirst());
            for (BerTlv value : parts.subList(1, parts.size())) {
                if (!isContextSpecific(value.tag())) {
                    throw new CvcFormatException("The certificate extensions are not well-formed");
                }
            }
        }
    }

    private static CvcAuthorization parseAuthorization(BerTlv authorizationObject) {
        List<BerTlv> fields = authorizationObject.children();
        if (fields.size() != 2 || fields.get(0).tag() != TAG_OBJECT_IDENTIFIER
                || fields.get(1).tag() != TAG_RELATIVE_AUTHORIZATION) {
            throw new CvcFormatException("The holder authorization holds a terminal type and an authorization");
        }
        byte[] rights = fields.get(1).value();
        String terminalType = objectIdentifier(fields.get(0));
        if (rights.length < 1 || rights.length > MAX_AUTHORIZATION_BYTES
                || rights.length != definedWidthOf(terminalType).orElse(rights.length)) {
            throw new CvcFormatException("The relative authorization has an unsupported length");
        }
        String role = switch (rights[0] & ROLE_MASK) {
            case 0xC0 -> ROLE_CVCA;
            case 0x80 -> ROLE_DV_DOMESTIC;
            case 0x40 -> ROLE_DV_FOREIGN;
            default -> ROLE_TERMINAL;
        };
        StringBuilder accessRights = new StringBuilder();
        for (int i = 0; i < rights.length; i++) {
            int value = i == 0 ? rights[i] & ~ROLE_MASK & 0xFF : rights[i] & 0xFF;
            accessRights.append(String.format(Locale.ROOT, "%02x", value));
        }
        return new CvcAuthorization(terminalType, role, accessRights.toString());
    }

    /** The width of the relative authorization that TR-03110 Part 4 defines for the terminal type, if it names one. */
    private static OptionalInt definedWidthOf(String terminalType) {
        if (INSPECTION_SYSTEM.equals(terminalType) || SIGNATURE_TERMINAL.equals(terminalType)) {
            return OptionalInt.of(1);
        }
        return AUTHENTICATION_TERMINAL.equals(terminalType) ? OptionalInt.of(5) : OptionalInt.empty();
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

    /** Whether the tag is of the context-specific class, which its first byte tells, whatever the tag's length. */
    private static boolean isContextSpecific(int tag) {
        int leadingByte = tag;
        while (leadingByte > 0xFF) {
            leadingByte >>= 8;
        }
        return (leadingByte & 0xC0) == 0x80;
    }

    /** A printable character of ISO/IEC 8859-1, the character set of the parts of a reference (A.7.1). */
    private static boolean isPrintableLatin1(int character) {
        return (character >= 0x20 && character < 0x7F) || character >= 0xA0;
    }

    private static String reference(byte[] value) {
        if (value.length < MIN_REFERENCE_LENGTH || value.length > MAX_REFERENCE_LENGTH) {
            throw new CvcFormatException("A reference of the certificate is not well-formed");
        }
        String reference = new String(value, StandardCharsets.ISO_8859_1);
        String country = reference.substring(0, COUNTRY_LENGTH);
        String mnemonic = reference.substring(COUNTRY_LENGTH, reference.length() - SEQUENCE_LENGTH);
        String sequence = reference.substring(reference.length() - SEQUENCE_LENGTH);
        boolean wellFormed = country.chars().allMatch(CvcCodec::isUppercaseLetter)
                && mnemonic.chars().allMatch(CvcCodec::isPrintableLatin1)
                && sequence.chars().allMatch(c -> isUppercaseLetter(c) || (c >= '0' && c <= '9'));
        if (!wellFormed) {
            throw new CvcFormatException("A reference of the certificate is not well-formed");
        }
        return reference;
    }

    private static boolean isUppercaseLetter(int character) {
        return character >= 'A' && character <= 'Z';
    }
}
