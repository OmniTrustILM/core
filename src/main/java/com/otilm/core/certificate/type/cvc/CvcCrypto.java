package com.otilm.core.certificate.type.cvc;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

/**
 * The keys and signatures of card verifiable certificates: ECDSA with the plain signature encoding of BSI TR-03110 Part
 * 3, appendix A, and RSA with PKCS#1 v1.5 or PSS.
 */
public final class CvcCrypto {

    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    private static final int MIN_RSA_BITS = 1024;
    private static final int MAX_RSA_BITS = 8192;
    private static final int MAX_RSA_EXPONENT_BITS = 32;

    /** The domain parameters TR-03110 standardizes, which BouncyCastle has no table of. */
    private static final List<String> CURVES = List
            .of("secp192r1", "secp224r1", "secp256r1", "secp384r1", "secp521r1", "brainpoolP192r1", "brainpoolP224r1",
                    "brainpoolP256r1", "brainpoolP320r1", "brainpoolP384r1", "brainpoolP512r1");

    private CvcCrypto() {
    }

    /**
     * The named curve of the key: the one its domain parameters describe, or, for a key that leaves them to the CVCA,
     * the one its public point lies on.
     *
     * @throws CvcFormatException when the key is an RSA key or is on none of the supported curves
     */
    public static String curveOf(CvcPublicKey key) {
        if (key.isRsa()) {
            throw new CvcFormatException("An RSA key has no curve");
        }
        return key.parameters() != null ? namedCurveOf(key.parameters()) : curveOfPoint(key.point());
    }

    /**
     * Refuses explicit domain parameters that are not those of a supported curve, comparing the numbers as they are
     * given, so that nothing is built from parameters the platform would refuse, and the work does not depend on the
     * size of what a certificate claims. The base point must be the uncompressed generator of the curve, and an omitted
     * cofactor is accepted.
     *
     * @throws CvcFormatException when the parameters are those of no supported curve
     */
    static void requireSupportedParameters(BigInteger prime, BigInteger a, BigInteger b, byte[] basePoint,
            BigInteger order, BigInteger cofactor) {
        for (String name : CURVES) {
            ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec(name);
            ECCurve curve = spec.getCurve();
            if (curve.getField().getCharacteristic().equals(prime) && curve.getA().toBigInteger().equals(a)
                    && curve.getB().toBigInteger().equals(b) && spec.getN().equals(order)
                    && (cofactor == null || spec.getH().equals(cofactor))
                    && Arrays.equals(spec.getG().getEncoded(false), basePoint)) {
                return;
            }
        }
        throw new CvcFormatException("The domain parameters are not those of a supported curve");
    }

    /**
     * Refuses an RSA key whose modulus is too short or too long, or even, or whose exponent is even, below 3, longer
     * than 32 bits (TR-03110 Part 3, A.7.3.2) or not below the modulus. It does not run the checks of the provider,
     * which refuses further keys, such as a modulus with a small factor, when {@link #publicKeyOf} builds the key.
     *
     * @throws CvcFormatException when the key is unusable
     */
    static void requireUsableRsaKey(BigInteger modulus, BigInteger exponent) {
        if (modulus.bitLength() < MIN_RSA_BITS || modulus.bitLength() > MAX_RSA_BITS || !modulus.testBit(0)) {
            throw new CvcFormatException(
                    "The RSA modulus must be odd and between " + MIN_RSA_BITS + " and " + MAX_RSA_BITS + " bits long");
        }
        if (exponent.compareTo(BigInteger.valueOf(3)) < 0 || !exponent.testBit(0)
                || exponent.bitLength() > MAX_RSA_EXPONENT_BITS || exponent.compareTo(modulus) >= 0) {
            throw new CvcFormatException("The RSA public exponent must be odd, at least 3, at most "
                    + MAX_RSA_EXPONENT_BITS + " bits long and below the modulus");
        }
    }

    /**
     * Whether both keys are of one kind and, for elliptic curves, on one curve: every certificate of a chain uses the
     * algorithm family and the parameters of its CVCA.
     */
    public static boolean usesSameDomain(CvcPublicKey first, CvcPublicKey second) {
        if (first.isRsa() || second.isRsa()) {
            return first.isRsa() && second.isRsa();
        }
        return curveOf(first).equals(curveOf(second));
    }

    public static PublicKey publicKeyOf(CvcPublicKey key) {
        if (key.isRsa()) {
            return rsaPublicKeyOf(key);
        }
        ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec(curveOf(key));
        try {
            ECPoint point = spec.getCurve().decodePoint(key.point());
            return KeyFactory.getInstance("EC", PROVIDER).generatePublic(new ECPublicKeySpec(point, spec));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new CvcFormatException("The public key cannot be used");
        }
    }

    private static PublicKey rsaPublicKeyOf(CvcPublicKey key) {
        try {
            return KeyFactory
                    .getInstance("RSA", PROVIDER)
                    .generatePublic(
                            new RSAPublicKeySpec(new BigInteger(1, key.modulus()), new BigInteger(1, key.exponent())));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new CvcFormatException("The public key cannot be used");
        }
    }

    /** The size in bits of the modulus of an RSA key, or of the field of the curve the key is on. */
    public static int keySize(CvcPublicKey key) {
        if (key.isRsa()) {
            return new BigInteger(1, key.modulus()).bitLength();
        }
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
            Signature verifier = Signature.getInstance(algorithmOf(signer.oid()).verifier(), PROVIDER);
            verifier.initVerify(publicKeyOf(signer));
            verifier.update(data);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | CvcFormatException | IllegalArgumentException e) {
            return false;
        }
    }

    /** The name of the signature algorithm of the key, as it is shown for a request. */
    public static String signatureAlgorithmOf(CvcPublicKey key) {
        return algorithmOf(key.oid()).displayName();
    }

    private static CvcAlgorithms.Algorithm algorithmOf(String oid) {
        return CvcAlgorithms
                .of(oid)
                .orElseThrow(() -> new CvcFormatException("The signature algorithm " + oid + " is not supported"));
    }

    private static String namedCurveOf(ECDomainParameters parameters) {
        for (String name : CURVES) {
            ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec(name);
            ECDomainParameters supported = new ECDomainParameters(spec.getCurve(), spec.getG(), spec.getN(),
                    spec.getH());
            // the equality of the parameters leaves out the cofactor, which must be that of the standard curve too
            if (supported.equals(parameters) && supported.getH().equals(parameters.getH())) {
                return name;
            }
        }
        throw new CvcFormatException("The domain parameters are not those of a supported curve");
    }

    private static String curveOfPoint(byte[] point) {
        for (String name : CURVES) {
            ECCurve curve = ECNamedCurveTable.getParameterSpec(name).getCurve();
            if (point.length != curve.getAffinePointEncodingLength(false)) {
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
