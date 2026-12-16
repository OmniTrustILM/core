package com.otilm.core.certificate.type.cvc;

import java.util.Arrays;
import java.util.Objects;

/**
 * What a CVC request needs to know about the key that signs it before its body is built.
 *
 * @param publicKeyInfo the public key as an X.509 SubjectPublicKeyInfo
 * @param algorithm the algorithm the key signs with under the selected signature attributes
 */
public record CvcSigningKey(byte[] publicKeyInfo, CvcSignatureAlgorithm algorithm) {

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcSigningKey(byte[] otherPublicKeyInfo, CvcSignatureAlgorithm otherAlgorithm)
                && Arrays.equals(publicKeyInfo, otherPublicKeyInfo) && Objects.equals(algorithm, otherAlgorithm);
    }

    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(publicKeyInfo) + Objects.hashCode(algorithm);
    }

    @Override
    public String toString() {
        return "CvcSigningKey[publicKeyInfo=" + Arrays.toString(publicKeyInfo) + ", algorithm=" + algorithm + "]";
    }
}
