package com.otilm.core.certificate.type.cvc;

import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.params.ECDomainParameters;

/**
 * The public key of a CVC or a request: the object identifier that names the signature algorithm and either the public
 * point of an elliptic curve key and, where the structure allows, its domain parameters, or the modulus and public
 * exponent of an RSA key.
 *
 * @param oid the object identifier of the signature algorithm of the key
 * @param point the public point, uncompressed; null for an RSA key
 * @param parameters the domain parameters, or null when the key leaves them to the CVCA or is an RSA key
 * @param modulus the composite modulus as unsigned big-endian bytes; null for an elliptic curve key
 * @param exponent the public exponent as unsigned big-endian bytes; null for an elliptic curve key
 */
public record CvcPublicKey(String oid, byte[] point, ECDomainParameters parameters, byte[] modulus, byte[] exponent) {

    public CvcPublicKey(String oid, byte[] point, ECDomainParameters parameters) {
        this(oid, point, parameters, null, null);
    }

    public static CvcPublicKey rsa(String oid, byte[] modulus, byte[] exponent) {
        return new CvcPublicKey(oid, null, null, modulus, exponent);
    }

    public boolean isRsa() {
        return modulus != null;
    }

    /** Whether both are the same key, whichever algorithm names the key. */
    public boolean sameKeyAs(CvcPublicKey other) {
        return Arrays.equals(point, other.point) && Arrays.equals(modulus, other.modulus)
                && Arrays.equals(exponent, other.exponent);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcPublicKey otherKey && Objects.equals(oid, otherKey.oid) && sameKeyAs(otherKey)
                && Objects.equals(parameters, otherKey.parameters);
    }

    @Override
    public int hashCode() {
        return Objects
                .hash(oid, Arrays.hashCode(point), Arrays.hashCode(modulus), Arrays.hashCode(exponent), parameters);
    }

    @Override
    public String toString() {
        return "CvcPublicKey[oid=" + oid + ", parameters=" + (parameters != null) + "]";
    }
}
