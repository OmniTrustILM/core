package com.otilm.core.certificate.type.cvc;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

/**
 * The curves and signatures of card verifiable certificates: ECDSA with the plain signature encoding of BSI TR-03110
 * Part 3, appendix A.
 */
public final class CvcCrypto {

    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    private static final List<String> CURVES = List
            .of("secp192r1", "secp224r1", "secp256r1", "secp384r1", "secp521r1", "brainpoolP192r1", "brainpoolP224r1",
                    "brainpoolP256r1", "brainpoolP320r1", "brainpoolP384r1", "brainpoolP512r1");

    private CvcCrypto() {
    }

    /**
     * The named curve of the key: the one its domain parameters describe, or, for a key that leaves them to the CVCA,
     * the one its public point lies on.
     *
     * @throws CvcFormatException when the key is on none of the supported curves
     */
    public static String curveOf(CvcPublicKey key) {
        return key.parameters() != null ? namedCurveOf(key.parameters()) : curveOfPoint(key.point());
    }

    public static PublicKey publicKeyOf(CvcPublicKey key) {
        ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec(curveOf(key));
        try {
            ECPoint point = spec.getCurve().decodePoint(key.point());
            return KeyFactory.getInstance("EC", PROVIDER).generatePublic(new ECPublicKeySpec(point, spec));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new CvcFormatException("The public key cannot be used: " + e.getMessage());
        }
    }

    /** The size in bits of the field of the curve the key is on. */
    public static int keySize(CvcPublicKey key) {
        return ECNamedCurveTable.getParameterSpec(curveOf(key)).getCurve().getFieldSize();
    }

    /**
     * Whether the signature of the certificate was made with the key, which is its issuer's, or its own if self-signed.
     */
    public static boolean verify(CvcCertificate certificate, CvcPublicKey signer) {
        return verify(signer, certificate.body().encoded(), certificate.signature());
    }

    /** Whether the signature of the request was made with the key of the request itself. */
    public static boolean verifyInner(CvcRequest request) {
        return verify(request.body().publicKey(), request.body().encoded(), request.innerSignature());
    }

    /** Whether the outer signature of an authenticated request was made with the previous key. */
    public static boolean verifyOuter(CvcRequest request, CvcPublicKey previous) {
        if (!request.isAuthenticated()) {
            return false;
        }
        byte[] signed = new byte[request.innerEncoded().length + request.outerAuthorityEncoded().length];
        System.arraycopy(request.innerEncoded(), 0, signed, 0, request.innerEncoded().length);
        System
                .arraycopy(request.outerAuthorityEncoded(), 0, signed, request.innerEncoded().length,
                        request.outerAuthorityEncoded().length);
        return verify(previous, signed, request.outerSignature());
    }

    private static boolean verify(CvcPublicKey signer, byte[] data, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(algorithmOf(signer.oid()), PROVIDER);
            verifier.initVerify(publicKeyOf(signer));
            verifier.update(data);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | CvcFormatException e) {
            return false;
        }
    }

    private static String algorithmOf(String oid) {
        return switch (oid.substring(CvcCodec.EC_KEY_OID_PREFIX.length())) {
            case "1" -> "SHA1withPLAIN-ECDSA";
            case "2" -> "SHA224withPLAIN-ECDSA";
            case "3" -> "SHA256withPLAIN-ECDSA";
            case "4" -> "SHA384withPLAIN-ECDSA";
            case "5" -> "SHA512withPLAIN-ECDSA";
            default -> throw new CvcFormatException("The signature algorithm " + oid + " is not supported");
        };
    }

    private static String namedCurveOf(CvcDomainParameters parameters) {
        for (String name : CURVES) {
            ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec(name);
            ECCurve curve = spec.getCurve();
            if (curve.getField().getCharacteristic().equals(parameters.primeModulus())
                    && curve.getA().toBigInteger().equals(parameters.firstCoefficient())
                    && curve.getB().toBigInteger().equals(parameters.secondCoefficient())
                    && spec.getN().equals(parameters.order()) && spec.getH().equals(parameters.cofactor())
                    && Arrays.equals(spec.getG().getEncoded(false), parameters.basePoint())) {
                return name;
            }
        }
        throw new CvcFormatException("The domain parameters are not those of a supported curve");
    }

    private static String curveOfPoint(byte[] point) {
        for (String name : CURVES) {
            ECCurve curve = ECNamedCurveTable.getParameterSpec(name).getCurve();
            if (point.length != 1 + 2 * ((curve.getFieldSize() + 7) / 8)) {
                continue;
            }
            try {
                if (curve.decodePoint(point).isValid()) {
                    return name;
                }
            } catch (IllegalArgumentException notOnThisCurve) {
                // the point lies on another curve of the same size, if on any
            }
        }
        throw new CvcFormatException("The public point is on none of the supported curves");
    }
}
