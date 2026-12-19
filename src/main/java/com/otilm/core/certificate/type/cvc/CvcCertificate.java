package com.otilm.core.certificate.type.cvc;

import java.util.Arrays;
import java.util.Objects;

/** A card verifiable certificate. */
public record CvcCertificate(CvcBody body, byte[] signature, byte[] encoded) {

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcCertificate(CvcBody otherBody, byte[] otherSignature, byte[] otherEncoded)
                && Objects.equals(body, otherBody) && Arrays.equals(signature, otherSignature)
                && Arrays.equals(encoded, otherEncoded);
    }

    @Override
    public int hashCode() {
        return Objects.hash(body, Arrays.hashCode(signature), Arrays.hashCode(encoded));
    }

    @Override
    public String toString() {
        return "CvcCertificate[body=" + body + "]";
    }
}
