package com.otilm.core.certificate.type.cvc;

import java.util.Arrays;
import java.util.Objects;

/**
 * A card verifiable certificate request, plain or authenticated.
 *
 * @param innerSignature the signature made with the key of the request
 * @param innerEncoded the request without the outer part, which the outer signature covers
 * @param outerAuthorityReference the holder reference of the previous certificate, or null in a plain request
 * @param outerAuthorityEncoded the outer authority reference as it was read, or null in a plain request
 * @param outerSignature the signature made with the key of the previous certificate, or null in a plain request
 */
public record CvcRequest(CvcBody body, byte[] innerSignature, byte[] innerEncoded, String outerAuthorityReference,
        byte[] outerAuthorityEncoded, byte[] outerSignature, byte[] encoded) {

    public boolean isAuthenticated() {
        return outerSignature != null;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcRequest(CvcBody otherBody, byte[] otherInnerSignature, byte[] otherInnerEncoded, String otherOuterAuthorityReference, byte[] otherOuterAuthorityEncoded, byte[] otherOuterSignature, byte[] otherEncoded)
                && Objects.equals(body, otherBody) && Arrays.equals(innerSignature, otherInnerSignature)
                && Arrays.equals(innerEncoded, otherInnerEncoded)
                && Objects.equals(outerAuthorityReference, otherOuterAuthorityReference)
                && Arrays.equals(outerAuthorityEncoded, otherOuterAuthorityEncoded)
                && Arrays.equals(outerSignature, otherOuterSignature) && Arrays.equals(encoded, otherEncoded);
    }

    @Override
    public int hashCode() {
        return Objects
                .hash(body, Arrays.hashCode(innerSignature), Arrays.hashCode(innerEncoded), outerAuthorityReference,
                        Arrays.hashCode(outerAuthorityEncoded), Arrays.hashCode(outerSignature),
                        Arrays.hashCode(encoded));
    }

    @Override
    public String toString() {
        return "CvcRequest[body=" + body + ", authenticatedBy=" + outerAuthorityReference + "]";
    }
}
