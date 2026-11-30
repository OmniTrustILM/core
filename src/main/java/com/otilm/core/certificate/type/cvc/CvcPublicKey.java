package com.otilm.core.certificate.type.cvc;

import java.util.Arrays;
import java.util.Objects;

/**
 * The public key of a CVC or a request: the object identifier that names the signature algorithm, the public point and,
 * where the structure allows, the domain parameters.
 *
 * @param oid the object identifier of the signature algorithm of the key
 * @param point the public point, uncompressed
 * @param parameters the domain parameters, or null when the key leaves them to the CVCA
 */
public record CvcPublicKey(String oid, byte[] point, CvcDomainParameters parameters) {

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcPublicKey(String otherOid, byte[] otherPoint, CvcDomainParameters otherParameters)
                && Objects.equals(oid, otherOid) && Arrays.equals(point, otherPoint)
                && Objects.equals(parameters, otherParameters);
    }

    @Override
    public int hashCode() {
        return Objects.hash(oid, Arrays.hashCode(point), parameters);
    }

    @Override
    public String toString() {
        return "CvcPublicKey[oid=" + oid + ", parameters=" + (parameters != null) + "]";
    }
}
