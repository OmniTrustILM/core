package com.otilm.core.certificate.type.cvc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.eac.EACObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

/**
 * Encodes a plain card verifiable certificate request, BSI TR-03110 Part 3: the body, which the key of the request
 * signs, and the request that wraps the body with that signature.
 */
public final class CvcRequestBuilder {

    private static final int TAG_REQUEST = 0x7F21;
    private static final int TAG_BODY = 0x7F4E;
    private static final int TAG_PROFILE_IDENTIFIER = 0x5F29;
    private static final int TAG_AUTHORITY_REFERENCE = 0x42;
    private static final int TAG_PUBLIC_KEY = 0x7F49;
    private static final int TAG_HOLDER_REFERENCE = 0x5F20;
    private static final String SHA_256 = "SHA-256";
    private static final String SHA_512 = "SHA-512";
    private static final int TAG_SIGNATURE = 0x5F37;
    private static final int TAG_PRIME_MODULUS = 0x81;
    private static final int TAG_FIRST_COEFFICIENT = 0x82;
    private static final int TAG_SECOND_COEFFICIENT = 0x83;
    private static final int TAG_BASE_POINT = 0x84;
    private static final int TAG_ORDER = 0x85;
    private static final int TAG_PUBLIC_POINT = 0x86;
    private static final int TAG_COFACTOR = 0x87;
    private static final int TAG_RSA_MODULUS = 0x81;
    private static final int TAG_RSA_EXPONENT = 0x82;

    private static final byte PROFILE_VERSION_1 = 0;
    private static final int MAX_LENGTH = 0xFFFF;

    private static final Map<String, String> ECDSA_OIDS = Map
            .of("SHA-224", EACObjectIdentifiers.id_TA_ECDSA_SHA_224.getId(), SHA_256,
                    EACObjectIdentifiers.id_TA_ECDSA_SHA_256.getId(), "SHA-384",
                    EACObjectIdentifiers.id_TA_ECDSA_SHA_384.getId(), SHA_512,
                    EACObjectIdentifiers.id_TA_ECDSA_SHA_512.getId());

    private static final Map<String, String> HASHES_OF_ECDSA = Map
            .of(X9ObjectIdentifiers.ecdsa_with_SHA224.getId(), "SHA-224", X9ObjectIdentifiers.ecdsa_with_SHA256.getId(),
                    SHA_256, X9ObjectIdentifiers.ecdsa_with_SHA384.getId(), "SHA-384",
                    X9ObjectIdentifiers.ecdsa_with_SHA512.getId(), SHA_512);

    private static final Map<String, String> RSA_V1_5_OIDS = Map
            .of(SHA_256, EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_256.getId(), SHA_512,
                    EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_512.getId());

    private static final Map<String, String> RSA_PSS_OIDS = Map
            .of(SHA_256, EACObjectIdentifiers.id_TA_RSA_PSS_SHA_256.getId(), SHA_512,
                    EACObjectIdentifiers.id_TA_RSA_PSS_SHA_512.getId());

    private static final Map<String, String> HASHES_OF_RSA_V1_5 = Map
            .of(PKCSObjectIdentifiers.sha256WithRSAEncryption.getId(), SHA_256,
                    PKCSObjectIdentifiers.sha512WithRSAEncryption.getId(), SHA_512);

    private static final Map<String, String> HASHES_BY_OID = Map
            .of(NISTObjectIdentifiers.id_sha256.getId(), SHA_256, NISTObjectIdentifiers.id_sha512.getId(), SHA_512);

    private static final Map<String, Integer> HASH_LENGTHS = Map.of(SHA_256, 32, SHA_512, 64);

    private CvcRequestBuilder() {
    }

    /**
     * The algorithm a request is signed with: ECDSA with SHA-224, SHA-256, SHA-384 or SHA-512, or RSA with SHA-256 or
     * SHA-512, either PKCS#1 v1.5 or PSS with a salt as long as the hash.
     *
     * @throws CvcFormatException when the signature algorithm is none of those
     */
    public static CvcSignatureAlgorithm algorithmOf(AlgorithmIdentifier signatureAlgorithm) {
        String oid = signatureAlgorithm.getAlgorithm().getId();
        if (HASHES_OF_ECDSA.containsKey(oid)) {
            return new CvcSignatureAlgorithm(HASHES_OF_ECDSA.get(oid), CvcSignatureAlgorithm.Scheme.ECDSA);
        }
        if (HASHES_OF_RSA_V1_5.containsKey(oid)) {
            return new CvcSignatureAlgorithm(HASHES_OF_RSA_V1_5.get(oid), CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5);
        }
        if (PKCSObjectIdentifiers.id_RSASSA_PSS.getId().equals(oid)) {
            return pssAlgorithmOf(signatureAlgorithm);
        }
        throw new CvcFormatException("The signature algorithm "
                + new DefaultAlgorithmNameFinder().getAlgorithmName(signatureAlgorithm)
                + " cannot sign a CVC request, which takes ECDSA with SHA-224, SHA-256, SHA-384 or SHA-512, or RSA with "
                + "SHA-256 or SHA-512");
    }

    private static CvcSignatureAlgorithm pssAlgorithmOf(AlgorithmIdentifier signatureAlgorithm) {
        RSASSAPSSparams parameters;
        try {
            parameters = RSASSAPSSparams.getInstance(signatureAlgorithm.getParameters());
        } catch (IllegalArgumentException e) {
            throw new CvcFormatException("The RSA-PSS parameters of the signature cannot be read");
        }
        if (parameters == null) {
            throw new CvcFormatException("The RSA-PSS parameters of the signature are missing");
        }
        String hash = HASHES_BY_OID.get(parameters.getHashAlgorithm().getAlgorithm().getId());
        if (hash == null) {
            throw new CvcFormatException("A CVC request signed with RSA-PSS takes SHA-256 or SHA-512");
        }
        AlgorithmIdentifier mask = parameters.getMaskGenAlgorithm();
        boolean mgf1WithTheHash = PKCSObjectIdentifiers.id_mgf1.equals(mask.getAlgorithm()) && hash
                .equals(HASHES_BY_OID
                        .get(AlgorithmIdentifier.getInstance(mask.getParameters()).getAlgorithm().getId()));
        if (!mgf1WithTheHash) {
            throw new CvcFormatException("A CVC request signed with RSA-PSS takes MGF1 with the hash of the signature");
        }
        if (parameters.getSaltLength().intValue() != HASH_LENGTHS.get(hash)) {
            throw new CvcFormatException("A CVC request signed with RSA-PSS takes a salt as long as the hash, "
                    + HASH_LENGTHS.get(hash) + " octets");
        }
        return new CvcSignatureAlgorithm(hash, CvcSignatureAlgorithm.Scheme.RSA_PSS);
    }

    /**
     * The signature as a CVC carries it. An ECDSA signature, given as DER, becomes r and s side by side, each as long
     * as the order of the curve of the key. An RSA signature is already plain and must be as long as the modulus.
     *
     * @throws CvcFormatException when the signature does not fit the key
     */
    public static byte[] plainSignature(byte[] signature, CvcPublicKey key) {
        if (key.isRsa()) {
            if (signature.length != signatureLength(key)) {
                throw new CvcFormatException("The signature is not as long as the modulus of the key");
            }
            return signature;
        }
        int length = signatureLength(key) / 2;
        BigInteger r;
        BigInteger s;
        try {
            ASN1Sequence pair = ASN1Sequence.getInstance(signature);
            if (pair.size() != 2) {
                throw new CvcFormatException("The signature is not a pair of integers");
            }
            r = ASN1Integer.getInstance(pair.getObjectAt(0)).getPositiveValue();
            s = ASN1Integer.getInstance(pair.getObjectAt(1)).getPositiveValue();
        } catch (IllegalArgumentException | ClassCastException e) {
            throw new CvcFormatException("The signature is not a DER encoded pair of integers");
        }
        if (byteLength(r) > length || byteLength(s) > length) {
            throw new CvcFormatException("The signature does not fit the curve of the key");
        }
        return concat(unsigned(r, length), unsigned(s, length));
    }

    /**
     * The public key of a request: an elliptic curve key with the explicit domain parameters of its curve, or an RSA
     * key with its modulus and exponent.
     *
     * @param publicKeyInfo the key as an X.509 SubjectPublicKeyInfo
     * @param algorithm the algorithm the request is signed with
     * @throws CvcFormatException when the key is not of the kind of the algorithm, is on an unsupported curve, or is an
     * unusable RSA key
     */
    public static CvcPublicKey keyOf(byte[] publicKeyInfo, CvcSignatureAlgorithm algorithm) {
        String algorithmOid = oidOf(algorithm);
        AsymmetricKeyParameter key;
        try {
            key = PublicKeyFactory.createKey(publicKeyInfo);
        } catch (IOException | IllegalArgumentException e) {
            throw new CvcFormatException("The stored public key cannot be read");
        }
        boolean rsaAlgorithm = algorithm.scheme() != CvcSignatureAlgorithm.Scheme.ECDSA;
        if (rsaAlgorithm) {
            if (!(key instanceof RSAKeyParameters rsaKey) || rsaKey.isPrivate()) {
                throw new CvcFormatException("The signature algorithm is RSA, but the key is not an RSA key");
            }
            CvcCrypto.requireUsableRsaKey(rsaKey.getModulus(), rsaKey.getExponent());
            return CvcPublicKey
                    .rsa(algorithmOid, unsigned(rsaKey.getModulus(), byteLength(rsaKey.getModulus())),
                            unsigned(rsaKey.getExponent(), byteLength(rsaKey.getExponent())));
        }
        if (!(key instanceof ECPublicKeyParameters ecKey)
                || !(ecKey.getParameters().getCurve() instanceof ECCurve.AbstractFp)) {
            throw new CvcFormatException("Only RSA keys and elliptic curve keys over a prime field are supported");
        }
        ECDomainParameters parameters = ecKey.getParameters();
        CvcCrypto
                .requireSupportedParameters(parameters.getCurve().getField().getCharacteristic(),
                        parameters.getCurve().getA().toBigInteger(), parameters.getCurve().getB().toBigInteger(),
                        parameters.getG().getEncoded(false), parameters.getN(), parameters.getH());
        return new CvcPublicKey(algorithmOid, ecKey.getQ().getEncoded(false), parameters);
    }

    private static String oidOf(CvcSignatureAlgorithm algorithm) {
        String oid = switch (algorithm.scheme()) {
            case ECDSA -> ECDSA_OIDS.get(algorithm.hash());
            case RSA_PKCS1_V1_5 -> RSA_V1_5_OIDS.get(algorithm.hash());
            case RSA_PSS -> RSA_PSS_OIDS.get(algorithm.hash());
        };
        if (oid == null) {
            throw new CvcFormatException("The hash " + algorithm.hash() + " has no CVC signature algorithm");
        }
        return oid;
    }

    /** The request body: profile identifier, authority reference, public key and holder reference. */
    public static byte[] body(CvcPublicKey key, String holderReference, String authorityReference) {
        return tlv(TAG_BODY,
                concat(tlv(TAG_PROFILE_IDENTIFIER, new byte[]{PROFILE_VERSION_1}),
                        tlv(TAG_AUTHORITY_REFERENCE, authorityReference.getBytes(StandardCharsets.ISO_8859_1)),
                        publicKeyObject(key),
                        tlv(TAG_HOLDER_REFERENCE, holderReference.getBytes(StandardCharsets.ISO_8859_1))));
    }

    /** The request: the body followed by the plain signature, see {@link #plainSignature}. */
    public static byte[] request(byte[] body, byte[] signature) {
        return tlv(TAG_REQUEST, concat(body, tlv(TAG_SIGNATURE, signature)));
    }

    /** The length of the plain signature of a key: the modulus for RSA; r and s, each as long as the curve order. */
    public static int signatureLength(CvcPublicKey key) {
        if (key.isRsa()) {
            return byteLength(new BigInteger(1, key.modulus()));
        }
        if (key.parameters() == null) {
            throw new CvcFormatException("The key carries no domain parameters, so its signature length is unknown");
        }
        return 2 * byteLength(key.parameters().getN());
    }

    private static byte[] publicKeyObject(CvcPublicKey key) {
        ECDomainParameters parameters = key.parameters();
        byte[] algorithm = objectIdentifier(key.oid());
        if (key.isRsa()) {
            return tlv(TAG_PUBLIC_KEY,
                    concat(algorithm, tlv(TAG_RSA_MODULUS, key.modulus()), tlv(TAG_RSA_EXPONENT, key.exponent())));
        }
        if (parameters == null) {
            throw new CvcFormatException("A CVC request carries the domain parameters of its key");
        }
        BigInteger prime = parameters.getCurve().getField().getCharacteristic();
        BigInteger firstCoefficient = parameters.getCurve().getA().toBigInteger();
        BigInteger secondCoefficient = parameters.getCurve().getB().toBigInteger();
        return tlv(TAG_PUBLIC_KEY,
                concat(algorithm, tlv(TAG_PRIME_MODULUS, unsigned(prime, byteLength(prime))),
                        tlv(TAG_FIRST_COEFFICIENT, unsigned(firstCoefficient, byteLength(firstCoefficient))),
                        tlv(TAG_SECOND_COEFFICIENT, unsigned(secondCoefficient, byteLength(secondCoefficient))),
                        tlv(TAG_BASE_POINT, parameters.getG().getEncoded(false)),
                        tlv(TAG_ORDER, unsigned(parameters.getN(), byteLength(parameters.getN()))),
                        tlv(TAG_PUBLIC_POINT, key.point()),
                        tlv(TAG_COFACTOR, unsigned(parameters.getH(), byteLength(parameters.getH())))));
    }

    private static byte[] objectIdentifier(String oid) {
        try {
            return new ASN1ObjectIdentifier(oid).getEncoded();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] tlv(int tag, byte[] value) {
        if (value.length > MAX_LENGTH) {
            throw new CvcFormatException("An object of a CVC request holds at most 65,535 octets");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (tag > 0xFF) {
            out.write(tag >> 8);
        }
        out.write(tag & 0xFF);
        if (value.length < 0x80) {
            out.write(value.length);
        } else if (value.length <= 0xFF) {
            out.write(0x81);
            out.write(value.length);
        } else {
            out.write(0x82);
            out.write(value.length >> 8);
            out.write(value.length & 0xFF);
        }
        out.writeBytes(value);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    private static int byteLength(BigInteger number) {
        return Math.max(1, (number.bitLength() + 7) / 8);
    }

    private static byte[] unsigned(BigInteger number, int length) {
        byte[] bytes = number.toByteArray();
        int start = bytes.length > length && bytes[0] == 0 ? 1 : 0;
        byte[] result = new byte[length];
        System.arraycopy(bytes, start, result, length - (bytes.length - start), bytes.length - start);
        return result;
    }
}
