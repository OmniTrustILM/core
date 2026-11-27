package com.otilm.core.certificate.type.cvc;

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
}
